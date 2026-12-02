use crate::failure::{CliFailure, SessionFailure};
use neco_atproto::{
    credentials::StoredSession,
    oauth::{
        OAuthNetwork, OAuthSessionStore, OAuthStoreFailure, OAuthStoreKey, OAuthStoreOperation,
        OAuthStoreSlot, OAuthStoredBytes,
    },
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub struct FileSessionStore {
    directory: PathBuf,
}

impl FileSessionStore {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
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

    pub fn load_active(&mut self) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        load(&self.directory.join("active.json"))
    }

    pub fn remove_active(&mut self) -> Result<(), OAuthStoreFailure> {
        remove(&self.directory.join("active.json"))
    }

    pub fn active_session(
        &mut self,
        command: &'static str,
        network: OAuthNetwork,
    ) -> Result<StoredSession, SessionFailure> {
        let bytes = self
            .load_active()
            .map_err(SessionFailure::Store)?
            .ok_or_else(|| SessionFailure::NotLoggedIn {
                command,
                path: self.directory.join("active.json"),
            })?;
        StoredSession::decode(network, &bytes).map_err(SessionFailure::Credential)
    }

    fn slot_path(
        &self,
        slot: OAuthStoreSlot,
        opaque_id: &str,
    ) -> Result<PathBuf, OAuthStoreFailure> {
        match slot {
            OAuthStoreSlot::Active => Ok(self.directory.join("active.json")),
            OAuthStoreSlot::Pending
                if !opaque_id.is_empty()
                    && opaque_id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
                    }) =>
            {
                Ok(self.directory.join(format!("pending-{opaque_id}.json")))
            }
            OAuthStoreSlot::Pending => Err(OAuthStoreFailure::invalid_bytes()),
        }
    }
}

impl OAuthSessionStore for FileSessionStore {
    fn load(&mut self, key: &OAuthStoreKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        load(&self.slot_path(key.slot(), key.opaque_id())?)
    }

    fn save(
        &mut self,
        key: &OAuthStoreKey,
        bytes: &OAuthStoredBytes,
    ) -> Result<(), OAuthStoreFailure> {
        let path = self.slot_path(key.slot(), key.opaque_id())?;
        save(&path, bytes)
    }

    fn remove(&mut self, key: &OAuthStoreKey) -> Result<(), OAuthStoreFailure> {
        remove(&self.slot_path(key.slot(), key.opaque_id())?)
    }
}

fn load(path: &Path) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
    match fs::read(path) {
        Ok(bytes) => OAuthStoredBytes::from_bytes(bytes).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(OAuthStoreFailure::io(
            OAuthStoreOperation::Load,
            error.kind(),
        )),
    }
}

fn save(path: &Path, bytes: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
    let fail = |error: io::Error| OAuthStoreFailure::io(OAuthStoreOperation::Save, error.kind());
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
    temporary.persist(path).map_err(|error| fail(error.error))?;
    Ok(())
}

fn remove(path: &Path) -> Result<(), OAuthStoreFailure> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(OAuthStoreFailure::io(
            OAuthStoreOperation::Remove,
            error.kind(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> StoredSession {
        StoredSession::bearer(
            neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            url::Url::parse("http://localhost:2583").unwrap(),
            "access".into(),
            Some("refresh".into()),
        )
        .unwrap()
    }

    #[test]
    fn active_store_preserves_bytes_and_removes_the_slot() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().join("sessions"));
        let key = session().store_key();
        assert!(store.load(&key).unwrap().is_none());
        let bytes = session().encode().unwrap();
        store.save(&key, &bytes).unwrap();
        assert_eq!(
            store.load(&key).unwrap().unwrap().as_bytes(),
            bytes.as_bytes()
        );
        assert_eq!(
            store.load_active().unwrap().unwrap().as_bytes(),
            bytes.as_bytes()
        );
        let replacement = OAuthStoredBytes::from_bytes(b"replacement bytes".to_vec()).unwrap();
        store.save(&key, &replacement).unwrap();
        assert_eq!(
            store.load_active().unwrap().unwrap().as_bytes(),
            replacement.as_bytes()
        );
        store.remove_active().unwrap();
        assert!(store.load(&key).unwrap().is_none());
        store.save(&key, &bytes).unwrap();
        store.remove(&key).unwrap();
        store.remove(&key).unwrap();
        assert!(store.load_active().unwrap().is_none());
    }

    #[test]
    fn pending_slots_preserve_bytes_independently_of_active() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let pending = store
            .slot_path(OAuthStoreSlot::Pending, "opaque_id-1")
            .unwrap();
        let bytes = OAuthStoredBytes::from_bytes(vec![0, 255, 10, 13]).unwrap();
        save(&pending, &bytes).unwrap();
        store
            .save(&session().store_key(), &session().encode().unwrap())
            .unwrap();
        assert_eq!(
            load(&pending).unwrap().unwrap().as_bytes(),
            bytes.as_bytes()
        );
        store.remove_active().unwrap();
        assert!(load(&pending).unwrap().is_some());
        remove(&pending).unwrap();
        assert!(load(&pending).unwrap().is_none());
        assert!(store
            .slot_path(OAuthStoreSlot::Pending, "../active")
            .is_err());
    }

    #[test]
    #[cfg(unix)]
    fn saving_each_slot_replaces_existing_permissions_with_owner_only_access() {
        let directory = tempfile::tempdir().unwrap();
        let store = FileSessionStore::new(directory.path().to_owned());
        let bytes = OAuthStoredBytes::from_bytes(b"private".to_vec()).unwrap();
        for slot in [OAuthStoreSlot::Active, OAuthStoreSlot::Pending] {
            let path = store.slot_path(slot, "opaque").unwrap();
            save(&path, &bytes).unwrap();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            save(&path, &bytes).unwrap();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
