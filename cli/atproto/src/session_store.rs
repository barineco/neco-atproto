#[cfg(feature = "session-barrier")]
use crate::session_barrier::{self, BarrierPoint};
use crate::{
    failure::{CliFailure, SessionFailure},
    session_lock::{self, DEFAULT_LOCK_WAIT},
};
#[cfg(feature = "session-barrier")]
use neco_atproto::credentials::RefreshState;
use neco_atproto::{
    credentials::{StoredSession, StoredSessionFailure},
    oauth::{
        slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
        store::{NonceKey, PendingKey},
        DpopNonce, OAuthNetwork, OAuthSessionStore, OAuthStoreFailure, OAuthStoreOperation,
        OAuthStoredBytes,
    },
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(feature = "session-barrier")]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

pub struct FileSessionStore {
    directory: PathBuf,
    lock_wait: Duration,
    #[cfg(feature = "session-barrier")]
    refresh_lock_held: Arc<AtomicBool>,
}

impl FileSessionStore {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            lock_wait: DEFAULT_LOCK_WAIT,
            #[cfg(feature = "session-barrier")]
            refresh_lock_held: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    pub fn from_environment() -> Result<Self, CliFailure> {
        let base = match env::var_os("XDG_STATE_HOME") {
            Some(base) => PathBuf::from(base),
            None => PathBuf::from(env::var_os("HOME").ok_or_else(|| CliFailure::Io {
                operation: "read environment variable",
                target: PathBuf::from("HOME"),
                kind: io::ErrorKind::NotFound,
            })?)
            .join(".local/state"),
        };
        Ok(Self::new(base.join("necosystems/neco-atproto/cli")))
    }

    pub fn active_path(&self) -> PathBuf {
        self.directory.join("active.json")
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn lock_wait(&self) -> Duration {
        self.lock_wait
    }

    pub fn read_active_record(
        &mut self,
        network: Option<OAuthNetwork>,
    ) -> Result<Versioned<Occupant>, SessionFailure> {
        let path = self.active_path();
        let Some(bytes) = load(&path).map_err(SessionFailure::Store)? else {
            return Ok(Versioned::new(SessionRevision::ABSENT, Occupant::Vacant));
        };
        let decoded = match network {
            Some(network) => StoredSession::decode_record(network, &bytes),
            None => StoredSession::decode_record_any_network(&bytes),
        };
        match decoded {
            Ok(record) => Ok(record),
            Err(StoredSessionFailure::SchemaVersion { found, expected }) => {
                Err(SessionFailure::SchemaVersion {
                    path,
                    found,
                    expected,
                })
            }
            Err(StoredSessionFailure::OAuth(failure)) => Err(SessionFailure::Credential(failure)),
        }
    }

    pub fn active_session(
        &mut self,
        command: &'static str,
        network: OAuthNetwork,
    ) -> Result<Versioned<StoredSession>, SessionFailure> {
        let record = self.read_active_record(Some(network))?;
        match record.value {
            Occupant::Session(session) => Ok(Versioned::new(record.revision, session)),
            Occupant::Vacant => Err(SessionFailure::NotLoggedIn {
                command,
                path: self.active_path(),
            }),
        }
    }

    fn pending_path(&self, key: &PendingKey) -> Result<PathBuf, OAuthStoreFailure> {
        let opaque_id = key.opaque_id();
        if !opaque_id.is_empty()
            && opaque_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            Ok(self.directory.join(format!("pending-{opaque_id}.json")))
        } else {
            Err(OAuthStoreFailure::invalid_bytes())
        }
    }

    fn nonce_path(&self, key: &NonceKey) -> Result<PathBuf, OAuthStoreFailure> {
        let file_name = match key.file_name() {
            Ok(file_name) => file_name,
            Err(err) => {
                let _err = err;
                return Err(OAuthStoreFailure::invalid_bytes());
            }
        };
        Ok(self.directory.join(file_name))
    }
}

impl OAuthSessionStore for FileSessionStore {
    fn load(&mut self, key: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        load(&self.pending_path(key)?)
    }

    fn save(
        &mut self,
        key: &PendingKey,
        bytes: &OAuthStoredBytes,
    ) -> Result<(), OAuthStoreFailure> {
        let path = self.pending_path(key)?;
        save(&path, bytes)
    }

    fn remove(&mut self, key: &PendingKey) -> Result<(), OAuthStoreFailure> {
        remove(&self.pending_path(key)?)
    }

    fn read_active(&mut self) -> Result<Versioned<Occupant>, OAuthStoreFailure> {
        read_active_unlocked(&self.active_path())
    }

    fn replace_active(
        &mut self,
        expected: SessionRevision,
        next: Occupant,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        #[cfg(feature = "session-barrier")]
        let is_consumed = matches!(
            &next,
            Occupant::Session(session) if matches!(session.refresh_state(), RefreshState::Consumed)
        );
        #[cfg(feature = "session-barrier")]
        if !is_consumed {
            if self.refresh_lock_held.load(Ordering::SeqCst) {
                session_barrier::hit(BarrierPoint::SessionResultBeforeWrite);
            } else if matches!(&next, Occupant::Session(_)) {
                session_barrier::hit(BarrierPoint::LoginBeforeWrite);
            }
        }

        let next_rev = {
            let _slot_guard = session_lock::acquire_slot_lock(&self.directory, self.lock_wait)?;
            let active_path = self.active_path();
            let current = read_active_unlocked(&active_path)?;
            if current.revision != expected {
                return Err(OAuthStoreFailure::superseded(expected, current.revision));
            }

            if expected.is_absent() {
                let epoch = generate_epoch()?;
                let next_rev = SessionRevision::new(epoch, 1);
                let bytes = encode_record(next_rev, &next)?;
                save_exclusive(&active_path, &bytes)?;
                next_rev
            } else {
                let next_rev = expected
                    .next()
                    .ok_or_else(OAuthStoreFailure::invalid_bytes)?;
                let bytes = encode_record(next_rev, &next)?;
                save(&active_path, &bytes)?;
                next_rev
            }
        };

        #[cfg(feature = "session-barrier")]
        if is_consumed {
            session_barrier::hit(BarrierPoint::SessionConsumeBeforeSend);
        }

        Ok(next_rev)
    }

    fn clear_active(
        &mut self,
        expected: SessionRevision,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        #[cfg(feature = "session-barrier")]
        if self.refresh_lock_held.load(Ordering::SeqCst) {
            session_barrier::hit(BarrierPoint::SessionResultBeforeWrite);
        }

        let _slot_guard = session_lock::acquire_slot_lock(&self.directory, self.lock_wait)?;
        let active_path = self.active_path();
        let current = read_active_unlocked(&active_path)?;
        if current.revision != expected {
            return Err(OAuthStoreFailure::superseded(expected, current.revision));
        }
        match current.value {
            Occupant::Vacant => Ok(expected),
            Occupant::Session(_) => {
                let next_rev = expected
                    .next()
                    .ok_or_else(OAuthStoreFailure::invalid_bytes)?;
                let bytes = encode_record(next_rev, &Occupant::Vacant)?;
                save(&active_path, &bytes)?;
                Ok(next_rev)
            }
        }
    }

    fn lock_refresh(&mut self, wait: Duration) -> Result<RefreshLockGuard, OAuthStoreFailure> {
        #[cfg(feature = "session-barrier")]
        {
            session_lock::acquire_refresh_lock_tracked(
                &self.directory,
                wait,
                Arc::clone(&self.refresh_lock_held),
            )
        }
        #[cfg(not(feature = "session-barrier"))]
        {
            session_lock::acquire_refresh_lock(&self.directory, wait)
        }
    }

    fn read_nonce(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        let Some(bytes) = load(&self.nonce_path(key)?)? else {
            return Ok(None);
        };
        let text = match std::str::from_utf8(bytes.as_bytes()) {
            Ok(text) => text,
            Err(err) => {
                let _err = err;
                return Err(OAuthStoreFailure::invalid_bytes());
            }
        };
        match DpopNonce::parse(text.to_owned()) {
            Ok(nonce) => Ok(Some(nonce)),
            Err(err) => {
                let _err = err;
                Err(OAuthStoreFailure::invalid_bytes())
            }
        }
    }

    fn write_nonce(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        #[cfg(feature = "session-barrier")]
        session_barrier::hit(BarrierPoint::NonceBeforeWrite);

        let bytes = OAuthStoredBytes::from_bytes(nonce.text().as_bytes().to_vec())?;
        save(&self.nonce_path(key)?, &bytes)
    }
}

fn read_active_unlocked(path: &Path) -> Result<Versioned<Occupant>, OAuthStoreFailure> {
    match load(path)? {
        None => Ok(Versioned::new(SessionRevision::ABSENT, Occupant::Vacant)),
        Some(bytes) => match StoredSession::decode_record_any_network(&bytes) {
            Ok(record) => Ok(record),
            Err(err) => {
                let _err = err;
                Err(OAuthStoreFailure::invalid_bytes())
            }
        },
    }
}

fn encode_record(
    revision: SessionRevision,
    occupant: &Occupant,
) -> Result<OAuthStoredBytes, OAuthStoreFailure> {
    match StoredSession::encode_record(revision, occupant) {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            let _err = err;
            Err(OAuthStoreFailure::invalid_bytes())
        }
    }
}

fn generate_epoch() -> Result<u128, OAuthStoreFailure> {
    let mut bytes = [0u8; 16];
    let mut file = File::open("/dev/urandom")
        .map_err(|error| OAuthStoreFailure::io(OAuthStoreOperation::ReplaceActive, error))?;
    file.read_exact(&mut bytes)
        .map_err(|error| OAuthStoreFailure::io(OAuthStoreOperation::ReplaceActive, error))?;
    let epoch = u128::from_be_bytes(bytes);
    Ok(if epoch == 0 { 1 } else { epoch })
}

fn load(path: &Path) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
    match fs::read(path) {
        Ok(bytes) => OAuthStoredBytes::from_bytes(bytes).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(OAuthStoreFailure::io(OAuthStoreOperation::Load, error)),
    }
}

fn create_temp(
    path: &Path,
    bytes: &OAuthStoredBytes,
) -> Result<tempfile::NamedTempFile, OAuthStoreFailure> {
    let fail = |error: io::Error| OAuthStoreFailure::io(OAuthStoreOperation::Save, error);
    let parent = path.parent().ok_or_else(OAuthStoreFailure::invalid_bytes)?;
    fs::create_dir_all(parent).map_err(fail)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(fail)?;
    #[cfg(unix)]
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(fail)?;
    temporary.write_all(bytes.as_bytes()).map_err(fail)?;
    temporary.flush().map_err(fail)?;
    temporary.as_file().sync_all().map_err(fail)?;
    Ok(temporary)
}

fn save(path: &Path, bytes: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
    let fail = |error: io::Error| OAuthStoreFailure::io(OAuthStoreOperation::Save, error);
    let temporary = create_temp(path, bytes)?;
    temporary.persist(path).map_err(|error| fail(error.error))?;
    Ok(())
}

fn save_exclusive(path: &Path, bytes: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
    let fail = |error: io::Error| OAuthStoreFailure::io(OAuthStoreOperation::Save, error);
    let temporary = create_temp(path, bytes)?;
    match temporary.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            if let Ok(existing) = read_active_unlocked(path) {
                if existing.revision != SessionRevision::ABSENT {
                    return Err(OAuthStoreFailure::superseded(
                        SessionRevision::ABSENT,
                        existing.revision,
                    ));
                }
            }
            Err(fail(error.error))
        }
        Err(error) => Err(fail(error.error)),
    }
}

fn remove(path: &Path) -> Result<(), OAuthStoreFailure> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(OAuthStoreFailure::io(OAuthStoreOperation::Remove, error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure::CliSessionFailureKind;
    use neco_atproto::oauth::DpopNonceNamespace;
    use std::error::Error;

    fn session(access: &str, refresh: Option<&str>) -> StoredSession {
        StoredSession::bearer(
            neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            neco_atproto::HttpUrl::parse("http://localhost:2583").unwrap(),
            access.into(),
            refresh.map(str::to_owned),
        )
        .unwrap()
    }

    #[test]
    fn active_store_preserves_bytes_and_removes_the_slot() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().join("sessions"));
        let rev = store.read_active().unwrap().revision;
        assert_eq!(rev, SessionRevision::ABSENT);
        assert!(matches!(
            store.read_active().unwrap().value,
            Occupant::Vacant
        ));
        let rev = store
            .replace_active(rev, Occupant::Session(session("access", Some("refresh"))))
            .unwrap();
        assert!(matches!(
            store.read_active().unwrap().value,
            Occupant::Session(_)
        ));
        store.clear_active(rev).unwrap();
        assert!(matches!(
            store.read_active().unwrap().value,
            Occupant::Vacant
        ));
    }

    #[test]
    fn revision_is_monotone() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().join("sessions"));
        let r0 = store.read_active().unwrap().revision;
        assert_eq!(r0, SessionRevision::ABSENT);

        let r1 = store
            .replace_active(r0, Occupant::Session(session("acc-1", Some("ref-1"))))
            .unwrap();
        assert_ne!(r1.epoch, 0);
        assert_eq!(r1.revision, 1);

        let r2 = store
            .replace_active(r1, Occupant::Session(session("acc-2", Some("ref-2"))))
            .unwrap();
        assert_eq!(r2.epoch, r1.epoch);
        assert_eq!(r2.revision, 2);

        let r3 = store.clear_active(r2).unwrap();
        assert_eq!(r3.epoch, r1.epoch);
        assert_eq!(r3.revision, 3);
        assert!(matches!(
            store.read_active().unwrap().value,
            Occupant::Vacant
        ));

        let r3_noop = store.clear_active(r3).unwrap();
        assert_eq!(r3_noop, r3);

        let r4 = store
            .replace_active(r3, Occupant::Session(session("acc-3", Some("ref-3"))))
            .unwrap();
        assert_eq!(r4.epoch, r1.epoch);
        assert_eq!(r4.revision, 4);
    }

    #[test]
    fn stale_revision_is_superseded() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().join("sessions"));
        let r1 = store
            .replace_active(
                SessionRevision::ABSENT,
                Occupant::Session(session("acc-1", Some("ref-1"))),
            )
            .unwrap();
        let r2 = store
            .replace_active(r1, Occupant::Session(session("acc-2", Some("ref-2"))))
            .unwrap();

        let err = store
            .replace_active(r1, Occupant::Session(session("stale", Some("stale-ref"))))
            .unwrap_err();
        assert!(matches!(
            err,
            OAuthStoreFailure::Superseded {
                expected,
                found
            } if expected == r1 && found == r2
        ));
        let err_absent = store
            .replace_active(
                SessionRevision::ABSENT,
                Occupant::Session(session("stale", Some("stale-ref"))),
            )
            .unwrap_err();
        assert!(matches!(
            err_absent,
            OAuthStoreFailure::Superseded {
                expected,
                found
            } if expected == SessionRevision::ABSENT && found == r2
        ));
        let err_clear_session = store.clear_active(r1).unwrap_err();
        assert!(matches!(
            err_clear_session,
            OAuthStoreFailure::Superseded {
                expected,
                found
            } if expected == r1 && found == r2
        ));

        let r3 = store.clear_active(r2).unwrap();
        assert!(matches!(
            store.read_active().unwrap().value,
            Occupant::Vacant
        ));
        let err_clear_vacant = store.clear_active(r2).unwrap_err();
        assert!(matches!(
            err_clear_vacant,
            OAuthStoreFailure::Superseded {
                expected,
                found
            } if expected == r2 && found == r3
        ));
    }

    #[test]
    fn schema_one_fails_with_path_and_version() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let legacy_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/legacy/active-schema-v1.json");
        let legacy_bytes = fs::read(&legacy_path).unwrap();
        fs::write(store.active_path(), legacy_bytes).unwrap();

        let err = store.read_active_record(None).unwrap_err();
        assert_eq!(err.kind(), Some(CliSessionFailureKind::SchemaVersion));
        match &err {
            SessionFailure::SchemaVersion {
                path,
                found,
                expected,
            } => {
                assert_eq!(path, &store.active_path());
                assert_eq!(*found, 1);
                assert_eq!(*expected, 2);
            }
            other => panic!("expected SchemaVersion, got {other:?}"),
        }
        let message = err.to_string();
        assert!(message.contains(&store.active_path().display().to_string()));
        assert!(message.contains("1"));
        assert!(message.contains("log in again"));
    }

    #[test]
    fn schema_two_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let s = session("acc-rt", Some("ref-rt"));
        let r1 = store
            .replace_active(SessionRevision::ABSENT, Occupant::Session(s))
            .unwrap();
        let rec = store
            .read_active_record(Some(OAuthNetwork::Development))
            .unwrap();
        assert_eq!(rec.revision, r1);
        match rec.value {
            Occupant::Session(decoded) => {
                assert_eq!(
                    decoded.binding().did().as_str(),
                    "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
                );
                assert!(matches!(
                    decoded.refresh_state(),
                    neco_atproto::credentials::RefreshState::Available(_)
                ));
            }
            Occupant::Vacant => panic!("expected Session"),
        }

        let r2 = store.clear_active(r1).unwrap();
        let rec2 = store
            .read_active_record(Some(OAuthNetwork::Development))
            .unwrap();
        assert_eq!(rec2.revision, r2);
        assert!(matches!(rec2.value, Occupant::Vacant));
    }

    #[test]
    fn pending_slots_preserve_bytes_independently_of_active() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let pending = store.pending_path(&PendingKey::new("opaque_id-1")).unwrap();
        let bytes = OAuthStoredBytes::from_bytes(vec![0, 255, 10, 13]).unwrap();
        save(&pending, &bytes).unwrap();
        let rev = store.read_active().unwrap().revision;
        let rev = store
            .replace_active(rev, Occupant::Session(session("access", Some("refresh"))))
            .unwrap();
        assert_eq!(
            load(&pending).unwrap().unwrap().as_bytes(),
            bytes.as_bytes()
        );
        store.clear_active(rev).unwrap();
        assert!(load(&pending).unwrap().is_some());
        remove(&pending).unwrap();
        assert!(load(&pending).unwrap().is_none());
        assert!(store.pending_path(&PendingKey::new("../active")).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn sidecar_and_record_mode_0600() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let r1 = store
            .replace_active(
                SessionRevision::ABSENT,
                Occupant::Session(session("acc", Some("ref"))),
            )
            .unwrap();
        let _guard = store.lock_refresh(DEFAULT_LOCK_WAIT).unwrap();
        let nonce_key =
            NonceKey::from_origin_str("http://localhost:2583", DpopNonceNamespace::Authorization)
                .unwrap();
        store
            .write_nonce(&nonce_key, &DpopNonce::parse("nonce-1".into()).unwrap())
            .unwrap();
        drop(_guard);

        let nonce_path = store.nonce_path(&nonce_key).unwrap();
        for path in [
            store.active_path(),
            session_lock::lock_path(store.directory(), true),
            session_lock::lock_path(store.directory(), false),
            nonce_path,
        ] {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                path.display()
            );
        }

        let _ = store.clear_active(r1).unwrap();
        assert_eq!(
            fs::metadata(store.active_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn store_failure_keeps_source_in_file_store() {
        let directory = tempfile::tempdir().unwrap();
        let file_blocking_dir = directory.path().join("not-a-dir");
        fs::write(&file_blocking_dir, b"file").unwrap();
        let mut store = FileSessionStore::new(file_blocking_dir);
        let err = store.load(&PendingKey::new("pending")).unwrap_err();
        let io_err = err
            .source()
            .and_then(|src| src.downcast_ref::<std::io::Error>())
            .expect("io::Error source");
        assert_eq!(io_err.kind(), std::io::ErrorKind::NotADirectory);
    }
}
