use neco_atproto_server_core::context::ServerFailure;
use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use neco_atproto_core::{Did, Handle};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{PlcSigner, SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::resolver::{
    IdentityResolver, IdentityTransport, ResolutionEnvironment, ResolutionObservation,
    ResolvingIdentity,
};
use neco_atproto_identity::types::SourceKind;
use neco_atproto_repo::commit_sign::VerifiedUnsignedCommit;
use neco_secp::SecretKey;

use crate::api::{atomic_write, restrict_owner_only, PdsSigningKey};
use crate::builder::PdsApp;
use crate::plc_directory::PlcDirectoryPort;
use crate::signing::{
    ensure_directory_owner_only, ensure_file_owner_only, BoundRepositoryKey, FileRepositoryKeyPort,
    PreparedRepositoryKey, RepositoryKeyPort, RepositoryPublicKey, RepositorySigningFailure,
};
use crate::{PdsBuilder, PdsError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalPdsStorage {
    Memory,
    File(PathBuf),
}

#[derive(Clone, Debug)]
pub struct LocalPdsLaunch {
    pub bind: SocketAddr,
    pub storage: LocalPdsStorage,
}

pub fn canonical_endpoint(bind: SocketAddr) -> String {
    format!("http://{bind}")
}

#[derive(Debug)]
pub enum PdsRuntimeFailure {
    Io(ServerFailure),
    Pds(ServerFailure),
    Identity(ServerFailure),
    RepositoryKey(ServerFailure),
    Decode(ServerFailure),
    UnsupportedPlcDirectoryFormat {
        path: PathBuf,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    ServerPanic,
}

impl std::fmt::Display for PdsRuntimeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(failure) | Self::Pds(failure) | Self::Identity(failure) | Self::RepositoryKey(failure) | Self::Decode(failure) => std::fmt::Display::fmt(failure, formatter),
            Self::UnsupportedPlcDirectoryFormat { path, .. } => write!(
                formatter,
                "PLC directory file {} uses a previous format with one operation per DID; this version supports operation lists per DID. Specify a new data directory with --data-dir.",
                path.display(),
            ),
            Self::ServerPanic => formatter.write_str("server thread panicked"),
        }
    }
}

impl std::error::Error for PdsRuntimeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(failure)
            | Self::Pds(failure)
            | Self::Identity(failure)
            | Self::RepositoryKey(failure)
            | Self::Decode(failure) => Some(failure),
            Self::UnsupportedPlcDirectoryFormat { source, .. } => Some(source.as_ref()),
            Self::ServerPanic => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct StopHandle {
    requested: Arc<AtomicBool>,
}

impl StopHandle {
    pub fn request_stop(&self) -> Result<(), PdsRuntimeFailure> {
        self.requested.store(true, Ordering::Release);
        Ok(())
    }
}

pub struct RunningLocalPds {
    endpoint: String,
    stop_handle: StopHandle,
    server: JoinHandle<Result<(), PdsRuntimeFailure>>,
}

impl RunningLocalPds {
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn stop_handle(&self) -> StopHandle {
        self.stop_handle.clone()
    }

    pub fn listener_thread_is_alive(&self) -> bool {
        !self.server.is_finished()
    }

    pub fn join(self) -> Result<(), PdsRuntimeFailure> {
        self.server
            .join()
            .map_err(|_| PdsRuntimeFailure::ServerPanic)??;
        Ok(())
    }
}

pub struct LocalPdsRuntime;

impl LocalPdsRuntime {
    pub fn start(launch: LocalPdsLaunch) -> Result<RunningLocalPds, PdsRuntimeFailure> {
        let listener = TcpListener::bind(launch.bind).map_err(|error| {
            PdsRuntimeFailure::Io(
                ServerFailure::new("listener binding failed")
                    .with_subject(launch.bind.to_string())
                    .with_source(error),
            )
        })?;
        let bound = listener.local_addr().map_err(|error| {
            PdsRuntimeFailure::Io(
                ServerFailure::new("bound address lookup failed")
                    .with_subject(launch.bind.to_string())
                    .with_source(error),
            )
        })?;
        let endpoint = canonical_endpoint(bound);
        let app = build_app(&launch, &endpoint)?;
        let requested = Arc::new(AtomicBool::new(false));
        let server_stop = requested.clone();
        let server = thread::spawn(move || {
            neco_atproto_server_core::http_host::serve_until_stopped(
                listener,
                app_router(app),
                server_stop,
            )
            .map_err(|error| {
                PdsRuntimeFailure::Io(ServerFailure::new("HTTP serving failed").with_source(error))
            })
        });
        Ok(RunningLocalPds {
            endpoint,
            stop_handle: StopHandle { requested },
            server,
        })
    }
}

fn app_router(
    app: PdsApp,
) -> neco_atproto_server_core::http_host::App<crate::builder::SharedState> {
    app.into_router()
}

fn build_app(launch: &LocalPdsLaunch, endpoint: &str) -> Result<PdsApp, PdsRuntimeFailure> {
    let (jwt_secret, plc_signer, directory, repository_keys, data_dir) = match &launch.storage {
        LocalPdsStorage::Memory => {
            let (jwt_secret, plc_secret) = generate_memory_secrets()?;
            let signer = PdsSigningKey::from_bytes(plc_secret).map_err(pds_failure)?;
            let directory = Arc::new(LocalPlcDirectory::default());
            let keys = Arc::new(MemoryRepositoryKeyPort::default());
            (
                jwt_secret,
                signer,
                directory,
                keys as Arc<dyn RepositoryKeyPort>,
                None,
            )
        }
        LocalPdsStorage::File(data_dir) => {
            fs::create_dir_all(data_dir).map_err(io_failure)?;
            ensure_directory_owner_only(data_dir).map_err(repository_failure)?;
            let jwt_secret = load_or_create_secret(&data_dir.join("jwt-secret"))?;
            let plc_secret = load_or_create_secret(&data_dir.join("plc-signing-key"))?;
            let signer = PdsSigningKey::from_bytes(plc_secret).map_err(pds_failure)?;
            let directory = Arc::new(LocalPlcDirectory::from_file(
                data_dir.join("plc-directory.json"),
            )?);
            let keys = Arc::new(
                FileRepositoryKeyPort::open(data_dir.join("repository-keys"))
                    .map_err(repository_failure)?,
            );
            (
                jwt_secret,
                signer,
                directory,
                keys as Arc<dyn RepositoryKeyPort>,
                Some(data_dir.clone()),
            )
        }
    };
    let resolver: Arc<Mutex<dyn IdentityResolver + Send>> = Arc::new(Mutex::new(
        ResolvingIdentity::new((*directory).clone(), ResolutionEnvironment::Development),
    ));
    let plc_directory: Arc<dyn PlcDirectoryPort> = directory.clone();
    let builder = PdsBuilder::new(Did::new("did:web:localhost").map_err(|error| {
        PdsRuntimeFailure::Pds(ServerFailure::new("local server DID is invalid").with_source(error))
    })?)
    .jwt_secret(jwt_secret)
    .pds_endpoint(endpoint)
    .plc_signer(Arc::new(plc_signer) as Arc<dyn PlcSigner + Send + Sync>)
    .repository_key_port(repository_keys)
    .identity_resolver(resolver)
    .plc_directory(plc_directory)
    .enable_firehose();
    let app = match data_dir {
        Some(path) => builder.data_dir(path).build_file().map_err(pds_failure)?,
        None => builder.build_memory().map_err(pds_failure)?,
    };
    let documents = (*directory).clone();
    Ok(app.serve_plc_documents(Arc::new(move |did: &Did| {
        documents
            .clone()
            .resolve_did(did)
            .map(|observation| observation.raw().to_vec())
    })))
}

fn generate_memory_secrets() -> Result<([u8; 32], [u8; 32]), PdsRuntimeFailure> {
    let jwt_secret = SecretKey::generate()
        .map_err(|cause| {
            PdsRuntimeFailure::Pds(
                ServerFailure::new("local JWT secret generation failed").with_source(cause),
            )
        })?
        .to_bytes();
    let plc_secret = SecretKey::generate()
        .map_err(|cause| {
            PdsRuntimeFailure::Pds(
                ServerFailure::new("local PLC signing key generation failed").with_source(cause),
            )
        })?
        .to_bytes();
    Ok((jwt_secret, plc_secret))
}

fn pds_failure(error: PdsError) -> PdsRuntimeFailure {
    PdsRuntimeFailure::Pds(ServerFailure::new("PDS operation failed").with_source(error))
}

fn io_failure(error: std::io::Error) -> PdsRuntimeFailure {
    PdsRuntimeFailure::Io(ServerFailure::new("local storage operation failed").with_source(error))
}

fn repository_failure(error: RepositorySigningFailure) -> PdsRuntimeFailure {
    PdsRuntimeFailure::RepositoryKey(
        ServerFailure::new("repository key operation failed").with_source(error),
    )
}

fn load_or_create_secret(path: &std::path::Path) -> Result<[u8; 32], PdsRuntimeFailure> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(PdsRuntimeFailure::Io(
                    ServerFailure::new("must be a regular file")
                        .with_subject(path.display().to_string()),
                ));
            }
            ensure_file_owner_only(path, &metadata).map_err(repository_failure)?;
            fs::read(path).map_err(io_failure)?.try_into().map_err(|_| {
                PdsRuntimeFailure::Decode(
                    ServerFailure::new("must contain 32 bytes")
                        .with_subject(path.display().to_string()),
                )
            })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let bytes = SecretKey::generate()
                .map_err(|cause| {
                    PdsRuntimeFailure::Pds(
                        ServerFailure::new("local secret generation failed").with_source(cause),
                    )
                })?
                .to_bytes();
            atomic_write(path, &bytes).map_err(io_failure)?;
            restrict_owner_only(path).map_err(io_failure)?;
            Ok(bytes)
        }
        Err(error) => Err(io_failure(error)),
    }
}

#[derive(Clone, Default)]
struct MemoryRepositoryKeyPort {
    keys: Arc<Mutex<BTreeMap<String, SecretKey>>>,
    prepared: Arc<Mutex<BTreeMap<String, SecretKey>>>,
}

impl MemoryRepositoryKeyPort {
    fn preparation_identity() -> Result<String, RepositorySigningFailure> {
        let secret = SecretKey::generate().map_err(|_| RepositorySigningFailure::InvalidKey)?;
        Ok(neco_base64::encode_url(&secret.to_bytes()))
    }

    fn public(secret: &SecretKey) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
        let public = secret
            .public_key()
            .map_err(|_| RepositorySigningFailure::InvalidKey)?;
        RepositoryPublicKey::new(
            neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
            &public.to_sec1_bytes(),
        )
        .map_err(RepositorySigningFailure::Identity)
    }

    fn lock<T>(value: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, RepositorySigningFailure> {
        value.lock().map_err(|_| {
            RepositorySigningFailure::ExternalPortFailure("local repository key lock".to_owned())
        })
    }
}

impl RepositoryKeyPort for MemoryRepositoryKeyPort {
    fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
        let secret = SecretKey::generate().map_err(|_| RepositorySigningFailure::InvalidKey)?;
        let identity = Self::preparation_identity()?;
        let public = Self::public(&secret)?;
        Self::lock(&self.prepared)?.insert(identity.clone(), secret);
        PreparedRepositoryKey::from_port(identity, public)
    }

    fn bind_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
        did: &Did,
    ) -> Result<BoundRepositoryKey, RepositorySigningFailure> {
        let secret = Self::lock(&self.prepared)?
            .remove(prepared.preparation_identity())
            .ok_or(RepositorySigningFailure::KeyUnavailable)?;
        Self::lock(&self.keys)?.insert(did.as_str().to_owned(), secret);
        Ok(BoundRepositoryKey {
            did: did.clone(),
            key_identity: prepared.public_key().identity()?,
            public_key: prepared.public_key().clone(),
        })
    }

    fn discard_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure> {
        Self::lock(&self.prepared)?.remove(prepared.preparation_identity());
        Ok(())
    }

    fn unbind_key(&self, did: &Did, _key_identity: &str) -> Result<(), RepositorySigningFailure> {
        Self::lock(&self.keys)?.remove(did.as_str());
        Ok(())
    }

    fn public_key(&self, did: &Did) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
        let keys = Self::lock(&self.keys)?;
        let secret = keys
            .get(did.as_str())
            .ok_or(RepositorySigningFailure::KeyUnavailable)?;
        Self::public(secret)
    }

    fn sign(
        &self,
        did: &Did,
        unsigned: &VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        let prehash = unsigned.prehash().map_err(|cause| {
            RepositorySigningFailure::Hash(crate::content_hash::ContentHashFailure::Digest(cause))
        })?;
        self.sign_prehash(did, prehash)
    }

    fn sign_prehash(
        &self,
        did: &Did,
        prehash: [u8; 32],
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        let keys = Self::lock(&self.keys)?;
        keys.get(did.as_str())
            .ok_or(RepositorySigningFailure::KeyUnavailable)?
            .sign_ecdsa_prehash(prehash)
            .map(|signature| signature.to_bytes())
            .map_err(|_| RepositorySigningFailure::InvalidSignature)
    }
}

#[derive(Clone, Default)]
struct LocalPlcDirectory {
    operations: Arc<Mutex<BTreeMap<String, Vec<SignedPlcOperation>>>>,
    file: Option<PathBuf>,
}

impl LocalPlcDirectory {
    fn replay(entries: &[SignedPlcOperation]) -> Result<VerifiedPlcState, IdentityFailure> {
        let genesis = entries.first().ok_or_else(|| {
            IdentityFailure::new(
                IdentityFailureKind::Plc,
                "replay_plc_operations",
                "local-plc-directory",
                "operations",
                "operation list is empty",
            )
        })?;
        entries.iter().skip(1).try_fold(
            VerifiedPlcState::from_genesis(genesis)?,
            |state, operation| state.apply(operation),
        )
    }
    fn failure(
        &self,
        kind: IdentityFailureKind,
        operation: &str,
        locator: &str,
        condition: &str,
    ) -> IdentityFailure {
        IdentityFailure::new(
            kind,
            operation,
            self.file
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "local-plc-directory".to_owned()),
            locator,
            condition,
        )
    }

    fn from_file(path: PathBuf) -> Result<Self, PdsRuntimeFailure> {
        let directory = Self {
            operations: Arc::new(Mutex::new(BTreeMap::new())),
            file: Some(path.clone()),
        };
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(PdsRuntimeFailure::Io(
                        ServerFailure::new("must be a regular file")
                            .with_subject(path.display().to_string()),
                    ));
                }
                ensure_file_owner_only(&path, &metadata).map_err(repository_failure)?;
                let bytes = fs::read(&path).map_err(io_failure)?;
                let stored: BTreeMap<String, Vec<serde_json::Value>> =
                    serde_json::from_slice(&bytes).map_err(|error| {
                        let previous_format =
                            serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(&bytes)
                                .is_ok_and(|operations| {
                                    !operations.is_empty()
                                        && operations.values().all(serde_json::Value::is_object)
                                });
                        if previous_format {
                            PdsRuntimeFailure::UnsupportedPlcDirectoryFormat {
                                path: path.clone(),
                                source: Box::new(error),
                            }
                        } else {
                            PdsRuntimeFailure::Decode(
                                ServerFailure::new("signed PLC operation lists required")
                                    .with_subject(path.display().to_string())
                                    .with_source(error),
                            )
                        }
                    })?;
                let mut operations = directory.operations.lock().map_err(|_| {
                    PdsRuntimeFailure::Identity(ServerFailure::new(
                        "local PLC directory lock is poisoned",
                    ))
                })?;
                for (did, entries) in stored {
                    let mut verified = Vec::new();
                    let mut state: Option<VerifiedPlcState> = None;
                    for raw in entries {
                        let operation = match &state {
                            Some(previous) => SignedPlcOperation::decode_update(
                                raw,
                                previous,
                                &path.display().to_string(),
                            ),
                            None => {
                                SignedPlcOperation::decode_genesis(raw, &path.display().to_string())
                            }
                        }
                        .map_err(|error| {
                            PdsRuntimeFailure::Decode(
                                ServerFailure::new("stored PLC operation verification failed")
                                    .with_subject(path.display().to_string())
                                    .with_source(error),
                            )
                        })?;
                        state = Some(
                            match &state {
                                Some(previous) => previous.apply(&operation),
                                None => VerifiedPlcState::from_genesis(&operation),
                            }
                            .map_err(|error| {
                                PdsRuntimeFailure::Identity(
                                    ServerFailure::new("stored PLC state verification failed")
                                        .with_source(error),
                                )
                            })?,
                        );
                        verified.push(operation);
                    }
                    if state.as_ref().map(|state| state.did().as_str()) != Some(did.as_str()) {
                        return Err(PdsRuntimeFailure::Decode(
                            ServerFailure::new("stored DID differs from operation DID")
                                .with_subject(did),
                        ));
                    }
                    operations.insert(did, verified);
                }
                drop(operations);
                Ok(directory)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(directory),
            Err(error) => Err(io_failure(error)),
        }
    }

    fn persist_operations(
        &self,
        operations: &BTreeMap<String, Vec<SignedPlcOperation>>,
    ) -> Result<(), IdentityFailure> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let raw: BTreeMap<_, _> = operations
            .iter()
            .map(|(did, operations)| {
                (
                    did,
                    operations
                        .iter()
                        .map(SignedPlcOperation::raw)
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        let bytes = serde_json::to_vec(&raw).map_err(|error| {
            self.failure(
                IdentityFailureKind::MalformedResponse,
                "persist_plc_operations",
                "operations",
                "JSON encoding failed",
            )
            .with_witness(error.to_string())
        })?;
        atomic_write(path, &bytes)
            .and_then(|()| restrict_owner_only(path))
            .map_err(|error| {
                self.failure(
                    IdentityFailureKind::Network,
                    "persist_plc_operations",
                    "operations",
                    "file write failed",
                )
                .with_witness(error.to_string())
            })
    }

    fn observation(
        &self,
        operation: &str,
        value: serde_json::Value,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        let raw = serde_json::to_vec(&value).map_err(|error| {
            self.failure(
                IdentityFailureKind::MalformedResponse,
                operation,
                "response",
                "JSON encoding failed",
            )
            .with_witness(error.to_string())
        })?;
        Ok(ResolutionObservation::new(
            operation,
            "local-plc-directory",
            raw,
            SourceKind::Plc,
        ))
    }
}

impl PlcDirectoryPort for LocalPlcDirectory {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure> {
        let digest = neco_sha2::Sha256::digest(operation.canonical_bytes()).map_err(|cause| {
            self.failure(
                IdentityFailureKind::Plc,
                "submit_plc_operation",
                did.as_str(),
                "operation digest failed",
            )
            .with_hash(neco_atproto_identity::IdentityHashFailure::Digest(cause))
        })?;
        let digest = crate::core::hex_lower(&digest);
        let mut operations = self.operations.lock().map_err(|_| {
            self.failure(
                IdentityFailureKind::Network,
                "submit_plc_operation",
                did.as_str(),
                "directory mutex poisoned",
            )
        })?;
        if operations
            .get(did.as_str())
            .and_then(|entries| entries.last())
            == Some(operation)
        {
            return Ok(digest);
        }
        let state = match operations.get(did.as_str()) {
            Some(entries) => Self::replay(entries)?.apply(operation)?,
            None => VerifiedPlcState::from_genesis(operation)?,
        };
        if state.did() != did {
            return Err(self.failure(
                IdentityFailureKind::Plc,
                "submit_plc_operation",
                did.as_str(),
                "operation DID differs from requested DID",
            ));
        }
        let mut next = operations.clone();
        next.entry(did.as_str().to_owned())
            .or_default()
            .push(operation.clone());
        self.persist_operations(&next)?;
        *operations = next;
        Ok(digest)
    }

    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
        let operations = self.operations.lock().map_err(|_| {
            self.failure(
                IdentityFailureKind::Network,
                "read_plc_state",
                did.as_str(),
                "directory mutex poisoned",
            )
        })?;
        let entries = operations.get(did.as_str()).ok_or_else(|| {
            self.failure(
                IdentityFailureKind::DidNotFound,
                "read_plc_state",
                did.as_str(),
                "DID not found",
            )
        })?;
        Self::replay(entries)
    }
}

impl IdentityTransport for LocalPlcDirectory {
    fn resolve_handle(
        &mut self,
        handle: &Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        let operations = self.operations.lock().map_err(|_| {
            self.failure(
                IdentityFailureKind::Network,
                "resolve_handle",
                handle.as_str(),
                "directory mutex poisoned",
            )
        })?;
        let alias = format!("at://{}", handle.as_str());
        let did = operations
            .iter()
            .find_map(|(did, entries)| {
                entries.last()?.raw()["alsoKnownAs"]
                    .as_array()
                    .is_some_and(|aliases| {
                        aliases.iter().any(|known| known.as_str() == Some(&alias))
                    })
                    .then_some(did)
            })
            .ok_or_else(|| {
                self.failure(
                    IdentityFailureKind::HandleNotFound,
                    "resolve_handle",
                    handle.as_str(),
                    "handle not found",
                )
            })?;
        self.observation("resolve_handle", serde_json::json!({"did": did}))
    }

    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        let operations = self.operations.lock().map_err(|_| {
            self.failure(
                IdentityFailureKind::Network,
                "resolve_did",
                did.as_str(),
                "directory mutex poisoned",
            )
        })?;
        let entries = operations.get(did.as_str()).ok_or_else(|| {
            self.failure(
                IdentityFailureKind::DidNotFound,
                "resolve_did",
                did.as_str(),
                "DID not found",
            )
        })?;
        let state = Self::replay(entries)?;
        let document = state.document()?;
        self.observation("resolve_did", document.raw().clone())
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{canonical_endpoint, generate_memory_secrets};

    #[test]
    fn canonical_endpoint_uses_the_declared_bind_address() {
        let ipv4: SocketAddr = "127.0.0.1:2583".parse().expect("IPv4 bind");
        let ipv6: SocketAddr = "[::1]:2583".parse().expect("IPv6 bind");
        assert_eq!(canonical_endpoint(ipv4), "http://127.0.0.1:2583");
        assert_eq!(canonical_endpoint(ipv6), "http://[::1]:2583");
    }

    #[test]
    fn memory_jwt_secret_and_plc_signing_key_are_distinct() {
        let secrets_are_distinct = generate_memory_secrets()
            .map(|(jwt_secret, plc_secret)| jwt_secret != plc_secret)
            .unwrap_or(false);
        assert!(secrets_are_distinct);
    }
}
