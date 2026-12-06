//! PDS core types: error enum, domain structs (Account, Session, RepoEntry, PdsCore),
//! utility functions (blob CID, auth store key), PdsCore basic impl block,
//! and the full `PdsContext` trait implementation for `PdsCore`.

use neco_atproto_repo::commit_manager::{RecordSchemaValidator, ValidateMode};
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::api::PdsTokenIssuer;
use crate::content_hash::ContentHashFailure;
use crate::store_adapter::PdsStoreAdapter;
use neco_atproto_core::{Cid, Did, Handle};
use neco_atproto_identity::plc::{PlcOperationBuilder, PlcSigner, VerifiedPlcState};
use neco_atproto_identity::resolver::IdentityResolver;
use neco_atproto_identity::types::DidDocument;
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError};
use neco_atproto_repo::commit_manager::CommitManager;
use neco_atproto_repo::CommitData;
use neco_atproto_server_core::context::{
    ApplyWritesInput, ApplyWritesOutput, CreateRecordOutput, PdsContext, PdsContextError,
    RecordProofOutcome, RepositoryOperationFailure, SyncGetRecordInput, UploadBlobOutput,
};
use neco_atproto_server_core::PdsState;
use neco_atproto_sync::{EventBus, SubscribeReposFrame, UnboundedEventChannel};
use neco_atproto_xrpc::server::AuthScope;
use neco_cid::Codec;
use necoherence::exact_json::JsonValue;
use serde_json::to_vec as json_encode;

#[cfg(feature = "test-fixtures")]
pub(crate) fn crash_account_creation_at(point: &str) {
    if std::env::var("PDS_ACCOUNT_CRASH_POINT").as_deref() == Ok(point) {
        std::process::abort();
    }
}

#[cfg(not(feature = "test-fixtures"))]
pub(crate) fn crash_account_creation_at(_point: &str) {}

/// PDS operation errors.
#[derive(Debug)]
pub enum PdsError {
    AccountExists,
    HandleTaken,
    AccountNotFound,
    InvalidCredentials,
    SessionNotFound,
    TokenExpired,
    TokenInvalid,
    BlobNotFound,
    Internal(ServerFailure),
    Identity(neco_atproto_identity::failure::IdentityFailure),
    Contracts(crate::contracts::PdsContractFailure),
}

impl std::fmt::Display for PdsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccountExists => write!(f, "account already exists"),
            Self::HandleTaken => write!(f, "handle already taken"),
            Self::AccountNotFound => write!(f, "account not found"),
            Self::InvalidCredentials => write!(f, "invalid credentials"),
            Self::SessionNotFound => write!(f, "session not found"),
            Self::TokenExpired => write!(f, "token expired"),
            Self::TokenInvalid => write!(f, "token invalid"),
            Self::BlobNotFound => write!(f, "blob not found"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
            Self::Identity(cause) => write!(f, "identity failure: {cause}"),
            Self::Contracts(cause) => write!(f, "contract initialization failure: {cause}"),
        }
    }
}

impl std::error::Error for PdsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Internal(failure) => Some(failure),
            Self::Identity(failure) => Some(failure),
            Self::Contracts(failure) => Some(failure),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct PlcPublicationFailure {
    pub submission: Option<neco_atproto_identity::failure::IdentityFailure>,
    pub observation: neco_atproto_identity::failure::IdentityFailure,
}

impl std::fmt::Display for PlcPublicationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.submission {
            Some(failure) => write!(f, "submission failed: {failure}; ")?,
            None => f.write_str("submission accepted; ")?,
        }
        write!(f, "observation failed: {}", self.observation)
    }
}

impl std::error::Error for PlcPublicationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.observation)
    }
}

#[derive(Clone)]
pub(crate) struct Account {
    pub(crate) did: Did,
    pub(crate) handle: Handle,
    pub(crate) email: Option<String>,
    pub(crate) password_hash: String,
    pub(crate) credentials_revoked: bool,
    pub(crate) availability: crate::account::AccountAvailability,
}

impl Account {
    pub(crate) fn permits_bearer_session(&self) -> bool {
        if self.credentials_revoked {
            return false;
        }
        let policy = self.availability.policy();
        if !matches!(
            policy,
            crate::account::AccountStatusPolicy::Normal
                | crate::account::AccountStatusPolicy::RepositoryRepair
        ) {
            return false;
        }
        self.availability.is_available()
            || policy == crate::account::AccountStatusPolicy::RepositoryRepair
    }
}

pub(crate) struct PendingAccountRepositoryKey {
    pub(crate) prepared: crate::signing::PreparedRepositoryKey,
    pub(crate) document: DidDocument,
    pub(crate) durable_genesis: bool,
}

fn prepared_key_from_intent(
    intent: &crate::persistent_state::PendingPlcGenesis,
) -> Result<crate::signing::PreparedRepositoryKey, PdsContextError> {
    let public =
        crate::signing::RepositoryPublicKey::from_did_key_for_state(&intent.repository_did_key)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("pending repository key decoding failed").with_source(error),
                )
            })?;
    crate::signing::PreparedRepositoryKey::from_port(intent.preparation_identity.clone(), public)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("prepared repository key restoration failed").with_source(error),
            )
        })
}

pub(crate) struct RepoEntry {
    pub(crate) state: PdsState<RepoBlockStore>,
}

#[derive(Debug, Clone)]
pub(crate) struct RepoBlockStore {
    base: crate::persistent_state::SharedBlockStore,
    pending: PendingRepositoryBlocks,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PendingRepositoryBlocks {
    blocks: BTreeMap<String, Vec<u8>>,
}

impl PendingRepositoryBlocks {
    fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.blocks
            .iter()
            .map(|(cid, bytes)| (cid.as_str(), bytes.as_slice()))
    }
}

impl BlockStore for PendingRepositoryBlocks {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        Ok(self.blocks.get(cid.as_str()).cloned())
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        self.blocks.insert(cid.as_str().to_owned(), data);
        Ok(())
    }
}

impl BlockStore for RepoBlockStore {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        self.pending.read_block(cid).and_then(|value| match value {
            Some(bytes) => Ok(Some(bytes)),
            None => self.base.read_block(cid),
        })
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        self.pending.write_block(cid, data)
    }
}

impl RepoBlockStore {
    pub(crate) fn new(base: crate::persistent_state::SharedBlockStore) -> Self {
        Self {
            base,
            pending: PendingRepositoryBlocks::default(),
        }
    }

    pub(crate) fn pending_blocks(&self) -> BTreeMap<String, crate::persistent_state::StoredBlock> {
        self.pending
            .iter()
            .map(|(cid, bytes)| {
                (
                    cid.to_owned(),
                    crate::persistent_state::StoredBlock {
                        codec: crate::persistent_state::StoredBlockCodec::DagCbor,
                        bytes: bytes.to_vec(),
                    },
                )
            })
            .collect()
    }

    pub(crate) fn flush_pending(&mut self) -> Result<(), BlockStoreError> {
        let writes = self
            .pending
            .iter()
            .map(|(cid, bytes)| {
                Cid::new(cid)
                    .map(|cid| (cid, bytes.to_vec()))
                    .map_err(|_| BlockStoreError::Io("pending block CID is invalid".to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (cid, bytes) in writes {
            self.base.write_block(cid, bytes)?;
        }
        self.pending = PendingRepositoryBlocks::default();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn corrupt_pending_block(&mut self, cid: &Cid) {
        self.pending
            .blocks
            .insert(cid.as_str().to_owned(), b"invalid closure block".to_vec());
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RepositoryFailureInjection {
    CorruptPendingCommit,
}

pub(crate) fn compute_blob_cid(data: &[u8]) -> Result<Cid, ContentHashFailure> {
    let binary = neco_atproto_repo::cid_bridge::compute_cid(Codec::Raw, data)
        .map_err(ContentHashFailure::Cid)?;
    neco_atproto_repo::binary_cid_to_core(&binary).map_err(ContentHashFailure::Cid)
}

pub(crate) fn session_store_key(token: &str) -> Result<String, ContentHashFailure> {
    crate::content_hash::sha256_hex(token.as_bytes())
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub type PdsEventBus = EventBus<UnboundedEventChannel<SubscribeReposFrame>>;
pub(crate) type BoxResponseFuture =
    Pin<Box<dyn Future<Output = neco_atproto_server_core::http_host::Response> + Send + 'static>>;
pub type PdsGetRouteHandler =
    Arc<dyn Fn(neco_atproto_server_core::http_host::Request) -> BoxResponseFuture + Send + Sync>;

pub(crate) fn build_event_bus(capacity: usize) -> PdsEventBus {
    EventBus::new(UnboundedEventChannel::new(), capacity)
}

pub struct PdsCore {
    pub(crate) contracts: Arc<crate::contracts::PdsContracts>,
    pub(crate) server_did: Did,
    pub(crate) pds_endpoint: String,
    pub(crate) available_user_domains: Vec<String>,
    pub(crate) contact_email: Option<String>,
    pub(crate) preferences: crate::preferences::PreferenceStore,
    pub(crate) repos: HashMap<String, RepoEntry>,
    pub(crate) pending_account_keys: HashMap<String, PendingAccountRepositoryKey>,
    pub(crate) plc_tokens: crate::plc_tokens::PlcTokenStore,
    pub(crate) store: PdsStoreAdapter,
    pub(crate) repository_store: crate::repository_store::RepositoryStore,
    #[cfg(test)]
    pub(crate) repository_failure_injection: Option<RepositoryFailureInjection>,
    pub(crate) token_issuer: PdsTokenIssuer,
    pub(crate) plc_signer: Option<Arc<dyn PlcSigner + Send + Sync>>,
    pub(crate) plc_directory: Option<Arc<dyn crate::plc_directory::PlcDirectoryPort>>,
    pub(crate) identity_resolver: Option<Arc<std::sync::Mutex<dyn IdentityResolver + Send>>>,
    pub(crate) repository_signing: crate::signing::RepositorySigningService,
    pub(crate) email_token_delivery: Option<Arc<dyn crate::account::EmailTokenDeliveryPort>>,
    pub(crate) event_bus: Option<Arc<PdsEventBus>>,
    pub(crate) admin_config: crate::admin::AdminConfig,
    pub(crate) extensions: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
}

impl PdsCore {
    #[cfg(test)]
    pub(crate) fn prepare_test_account_key(&mut self, did: &Did) -> Result<(), PdsContextError> {
        let prepared = self
            .repository_signing
            .prepare_account_key()
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("repository key preparation failed").with_source(error),
                )
            })?;
        let multibase = prepared
            .public_key()
            .did_key()
            .strip_prefix("did:key:")
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("prepared did:key is invalid"))
            })?
            .to_owned();
        let raw = serde_json::json!({
            "id": did.as_str(),
            "verificationMethod": [{
                "id": format!("{}#atproto", did.as_str()),
                "type": "Multikey",
                "controller": did.as_str(),
                "publicKeyMultibase": multibase,
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": self.pds_endpoint,
            }],
        });
        let document = neco_atproto_identity::document::decode_did_document(
            did,
            &serde_json::to_vec(&raw).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("test DID document encoding failed").with_source(error),
                )
            })?,
            "pds-test",
            neco_atproto_identity::types::SourceKind::Plc,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("test DID document decoding failed").with_source(error),
            )
        })?;
        self.pending_account_keys.insert(
            did.as_str().to_owned(),
            PendingAccountRepositoryKey {
                prepared,
                document,
                durable_genesis: false,
            },
        );
        Ok(())
    }

    pub(crate) fn decode_account_bytes(bytes: &[u8]) -> Result<Account, PdsContextError> {
        let value = crate::contracts::parse_exact_json_bytes(bytes).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account decoding failed").with_source(error),
            )
        })?;
        let did = value
            .get("did")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("persistent account DID is absent"))
            })
            .and_then(|value| {
                Did::new(value).map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("persistent account DID is invalid").with_source(cause),
                    )
                })
            })?;
        let handle = value
            .get("handle")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("persistent account handle is absent"))
            })
            .and_then(|value| {
                Handle::new(value).map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("persistent account handle is invalid")
                            .with_source(cause),
                    )
                })
            })?;
        let password_hash = value
            .get("passwordHash")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "persistent account password hash is absent",
                ))
            })?
            .to_owned();
        let credentials_revoked = value
            .get("credentialsRevoked")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let email = value
            .get("email")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let raw_json: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account JSON decoding failed").with_source(error),
            )
        })?;
        let availability: crate::account::AccountAvailability =
            serde_json::from_value(raw_json.get("availability").cloned().ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "persistent account availability is absent",
                ))
            })?)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("persistent account availability decoding failed")
                        .with_source(error),
                )
            })?;
        Ok(Account {
            did,
            handle,
            email,
            password_hash,
            credentials_revoked,
            availability,
        })
    }

    pub(crate) fn metadata_store(
        &self,
    ) -> Result<
        Arc<dyn crate::storage_ports::PdsMetadataStore>,
        crate::persistent_state::PersistenceFailure,
    > {
        self.store.metadata_store()
    }

    pub(crate) fn authenticate_account_credentials(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Account, PdsError> {
        let account = if identifier.starts_with("did:") {
            let did = Did::new(identifier.to_owned()).map_err(|_| PdsError::InvalidCredentials)?;
            self.load_account(did.as_str()).map_err(|err| {
                PdsError::Internal(ServerFailure::new("account lookup failed").with_source(err))
            })?
        } else {
            let handle = Handle::new(identifier).map_err(|_| PdsError::InvalidCredentials)?;
            self.load_account_by_handle(handle.as_str())
                .map_err(|err| {
                    PdsError::Internal(ServerFailure::new("handle lookup failed").with_source(err))
                })?
        };
        let account = account.ok_or(PdsError::InvalidCredentials)?;
        if account.credentials_revoked
            || !account.availability.is_available()
            || account.availability.policy() != crate::account::AccountStatusPolicy::Normal
            || !crate::api::pds_password_verify(&account.password_hash, password.as_bytes())
        {
            return Err(PdsError::InvalidCredentials);
        }
        Ok(account)
    }

    pub(crate) fn load_account(&self, did: &str) -> Result<Option<Account>, PdsContextError> {
        let Some(bytes) = self.store.get_account_by_did(did).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account loading failed").with_source(error),
            )
        })?
        else {
            return Ok(None);
        };
        Self::decode_account_bytes(&bytes).map(Some)
    }

    pub(crate) fn load_account_by_handle(
        &self,
        handle: &str,
    ) -> Result<Option<Account>, PdsContextError> {
        let Some(did) = self
            .store
            .resolve_handle(handle)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("handle lookup failed").with_source(error),
                )
            })?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        self.load_account(&did)
    }

    pub(crate) fn authorize_repository_write(
        &mut self,
        bearer_did: &Did,
        repository_did: &Did,
        actor_capability_identity: &str,
    ) -> Result<(), PdsContextError> {
        let receipt = self
            .repository_signing
            .authorize_public_write(bearer_did, repository_did, actor_capability_identity)
            .map_err(|_| PdsContextError::Forbidden)?;
        let persistent = self.repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        let bytes = receipt.encode().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository authority receipt encoding failed")
                    .with_source(error),
            )
        })?;
        persistent
            .metadata()
            .apply_batch(&[
                crate::storage_ports::MetadataBatchOp::Put {
                    table: crate::storage_ports::TABLE_SIGNING_KEY_REFS,
                    key: repository_did.as_str().to_owned(),
                    value: receipt.key_identity.as_bytes().to_vec(),
                },
                crate::storage_ports::MetadataBatchOp::Put {
                    table: crate::storage_ports::TABLE_DID_DOC_RECEIPTS,
                    key: repository_did.as_str().to_owned(),
                    value: bytes,
                },
            ])
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("repository authority persistence failed")
                        .with_source(error),
                )
            })?;
        Ok(())
    }

    pub(crate) fn new_with_store(
        server_did: Did,
        pds_endpoint: String,
        token_issuer: PdsTokenIssuer,
        store: PdsStoreAdapter,
        repository_signing: crate::signing::RepositorySigningService,
        contracts: Arc<crate::contracts::PdsContracts>,
    ) -> Result<Self, PdsError> {
        for intent in store.all_pending_plc_geneses().map_err(|error| {
            PdsError::Internal(
                ServerFailure::new("pending PLC genesis loading failed").with_source(error),
            )
        })? {
            let account_exists = store
                .get_account_by_did(&intent.did)
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("pending PLC account check failed").with_source(error),
                    )
                })?
                .is_some();
            crate::persistent_state::validate_pending_plc_genesis(
                &intent.handle,
                &intent,
                account_exists,
            )
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("pending PLC genesis validation failed").with_source(error),
                )
            })?;
            let prepared = prepared_key_from_intent(&intent).map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("pending repository key restoration failed")
                        .with_source(error),
                )
            })?;
            repository_signing
                .validate_prepared_account_key(&prepared)
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("pending PLC genesis prepared key verification failed")
                            .with_source(error),
                    )
                })?;
            if intent.stage == crate::persistent_state::PlcGenesisStage::KeyBound {
                repository_signing
                    .validate_bound_account_key(
                        &Did::new(&intent.did).map_err(|cause| {
                            PdsError::Internal(
                                ServerFailure::new("pending PLC DID is invalid").with_source(cause),
                            )
                        })?,
                        intent.bound_key_identity.as_deref().ok_or_else(|| {
                            PdsError::Internal(ServerFailure::new(
                                "pending bound key Identity is absent",
                            ))
                        })?,
                    )
                    .map_err(|error| {
                        PdsError::Internal(
                            ServerFailure::new("pending PLC genesis bound key verification failed")
                                .with_source(error),
                        )
                    })?;
            }
        }
        for bytes in store.all_accounts().map_err(|error| {
            PdsError::Internal(ServerFailure::new("account loading failed").with_source(error))
        })? {
            let _account = Self::decode_account_bytes(&bytes).map_err(|error| {
                PdsError::Internal(ServerFailure::new("account decoding failed").with_source(error))
            })?;
            let _authority = crate::signing::PersistentRepositoryAuthorityPort::decode_account(
                &bytes,
            )
            .map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("account authority decoding failed").with_source(error),
                )
            })?;
        }
        let repository_store = store.repository_store();
        let mut repos = HashMap::new();
        {
            let persistent = repository_store.persistent().map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("repository state lock failed").with_source(error),
                )
            })?;
            let shared_blocks = persistent.blocks().clone();
            let repo_heads = persistent.all_repo_heads().map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("repository heads loading failed").with_source(error),
                )
            })?;
            for (did, head) in repo_heads {
                let cid = Cid::new(&head.commit_cid).map_err(|cause| {
                    PdsError::Internal(
                        ServerFailure::new("persistent head CID is invalid").with_source(cause),
                    )
                })?;
                let bytes = shared_blocks
                    .read_block(&cid)
                    .map_err(|error| {
                        PdsError::Internal(
                            ServerFailure::new("commit block reading failed").with_source(error),
                        )
                    })?
                    .ok_or_else(|| {
                        PdsError::Internal(ServerFailure::new("persistent commit block is absent"))
                    })?;
                let commit = CommitData::decode(&bytes).map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("commit decoding failed").with_source(error),
                    )
                })?;
                let manager = CommitManager::new(
                    RepoBlockStore::new(shared_blocks.clone()),
                    &did,
                    Some((cid, commit)),
                );
                repos.insert(
                    did.clone(),
                    RepoEntry {
                        state: PdsState::new(
                            manager,
                            Box::new(repository_signing.signer(Did::new(did.clone()).map_err(
                                |cause| {
                                    PdsError::Internal(
                                        ServerFailure::new("persistent repository DID is invalid")
                                            .with_source(cause),
                                    )
                                },
                            )?)),
                        ),
                    },
                );
            }
        }
        Ok(Self {
            contracts,
            server_did,
            pds_endpoint,
            available_user_domains: Vec::new(),
            contact_email: None,
            preferences: crate::preferences::PreferenceStore::new(repository_store.clone()),
            plc_tokens: crate::plc_tokens::PlcTokenStore::new(repository_store.clone()),
            repos,
            pending_account_keys: HashMap::new(),
            store,
            repository_store,
            #[cfg(test)]
            repository_failure_injection: None,
            token_issuer,
            plc_signer: None,
            plc_directory: None,
            identity_resolver: None,
            repository_signing,
            email_token_delivery: None,
            event_bus: None,
            admin_config: crate::admin::AdminConfig::default(),
            extensions: HashMap::new(),
        })
    }

    pub(crate) fn verify_repository_startup(&self) -> Result<(), PdsError> {
        let (signing_key_references, did_document_receipts, all_accounts) = {
            let persistent = self.repository_store.persistent().map_err(|error| {
                PdsError::Internal(
                    ServerFailure::new("repository state lock failed").with_source(error),
                )
            })?;
            (
                persistent.all_signing_key_references().map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("signing key references loading failed")
                            .with_source(error),
                    )
                })?,
                persistent.all_did_document_receipts().map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("DID document receipts loading failed")
                            .with_source(error),
                    )
                })?,
                persistent.all_accounts().map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("hosted accounts loading failed").with_source(error),
                    )
                })?,
            )
        };
        for (did, account_bytes) in all_accounts {
            let did_value = Did::new(did.clone()).map_err(|cause| {
                PdsError::Internal(
                    ServerFailure::new("persistent hosted DID is invalid").with_source(cause),
                )
            })?;
            let authority =
                crate::signing::PersistentRepositoryAuthorityPort::decode_account(&account_bytes)
                    .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("hosted account authority decoding failed")
                            .with_source(error),
                    )
                })?;
            if !authority.availability.is_available()
                && authority.lifecycle
                    == crate::signing::RepositoryLifecycleState::EmbeddedPdsInactive
                && !signing_key_references.contains_key(&did)
                && !did_document_receipts.contains_key(&did)
            {
                continue;
            }
            self.repository_signing
                .verify_startup(
                    &did_value,
                    signing_key_references.get(&did).map(String::as_str),
                    did_document_receipts.get(&did).map(Vec::as_slice),
                )
                .map_err(|error| {
                    PdsError::Internal(
                        ServerFailure::new("repository authority startup verification failed")
                            .with_source(error),
                    )
                })?;
        }
        Ok(())
    }

    pub(crate) fn get_or_create_repo(
        &mut self,
        did: &Did,
    ) -> Result<&mut RepoEntry, PdsContextError> {
        let key = did.as_str().to_owned();
        let shared_blocks = self.store.shared_blocks().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository block store loading failed").with_source(error),
            )
        })?;
        let entry = self.repos.entry(key.clone());
        let repo = match entry {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let store = RepoBlockStore::new(shared_blocks);
                let cm = CommitManager::new(store, key.as_str(), None);
                let pds_state =
                    PdsState::new(cm, Box::new(self.repository_signing.signer(did.clone())));
                entry.insert(RepoEntry { state: pds_state })
            }
        };
        Ok(repo)
    }

    pub(crate) fn repo(&self, did: &Did) -> Option<&RepoEntry> {
        self.repos.get(did.as_str())
    }

    pub(crate) fn repo_mut(&mut self, did: &Did) -> Option<&mut RepoEntry> {
        self.repos.get_mut(did.as_str())
    }

    pub(crate) fn generate_plc_did(&mut self, handle: &Handle) -> Result<Did, PdsContextError> {
        let existing = self
            .store
            .pending_plc_genesis(handle.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("pending PLC genesis reading failed").with_source(error),
                )
            })?;
        let (intent, prepared, operation, newly_prepared) = if let Some(intent) = existing {
            let prepared = prepared_key_from_intent(&intent)?;
            let operation =
                crate::persistent_state::pending_genesis_operation(&intent).map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("PLC genesis restoration failed").with_source(error),
                    )
                })?;
            (intent, prepared, operation, false)
        } else {
            let signer = self.plc_signer.as_deref().ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("PLC signer not configured"))
            })?;
            let prepared = self
                .repository_signing
                .prepare_account_key()
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("repository key preparation failed").with_source(error),
                    )
                })?;
            let repository_did_key = prepared.public_key().did_key();
            let genesis = PlcOperationBuilder::new()
                .rotation_key(signer.did_key())
                .verification_method("atproto", &repository_did_key)
                .handle(handle)
                .pds_endpoint(&self.pds_endpoint)
                .build_genesis()
                .and_then(|unsigned| unsigned.sign_genesis(signer));
            let operation = match genesis {
                Ok(value) => value,
                Err(error) => {
                    let _ = self.repository_signing.discard_account_key(&prepared);
                    return Err(PdsContextError::Internal(
                        ServerFailure::new("PLC genesis creation failed").with_source(error),
                    ));
                }
            };
            let did_str = operation
                .genesis_did()
                .ok_or_else(|| {
                    PdsContextError::Internal(ServerFailure::new("PLC genesis DID is absent"))
                })?
                .as_str()
                .to_owned();
            let sig = operation.raw()["sig"]
                .as_str()
                .ok_or_else(|| {
                    PdsContextError::Internal(ServerFailure::new("PLC genesis signature is absent"))
                })?
                .to_owned();
            let intent = crate::persistent_state::PendingPlcGenesis {
                did: did_str,
                handle: handle.as_str().to_owned(),
                pds_endpoint: self.pds_endpoint.clone(),
                rotation_did_key: signer.did_key().to_owned(),
                preparation_identity: prepared.preparation_identity().to_owned(),
                repository_did_key,
                signature: sig,
                stage: crate::persistent_state::PlcGenesisStage::Prepared,
                bound_key_identity: None,
            };
            if let Err(error) = self.store.put_pending_plc_genesis(intent.clone()) {
                let _ = self.repository_signing.discard_account_key(&prepared);
                return Err(PdsContextError::Internal(
                    ServerFailure::new("pending PLC genesis persistence failed").with_source(error),
                ));
            }
            crash_account_creation_at("PreparedStored");
            (intent, prepared, operation, true)
        };
        let did_str = intent.did.clone();
        let did = match Did::new(did_str.clone()) {
            Ok(did) => did,
            Err(cause) => {
                if newly_prepared {
                    let _ = self.repository_signing.discard_account_key(&prepared);
                }
                return Err(PdsContextError::Internal(
                    ServerFailure::new("invalid generated did")
                        .with_subject(did_str.to_string())
                        .with_source(cause),
                ));
            }
        };
        let state = VerifiedPlcState::from_genesis(&operation).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("genesis DID verification failed").with_source(error),
            )
        })?;
        if state.did() != &did {
            return Err(PdsContextError::Internal(ServerFailure::new(
                "PLC genesis DID differs from account DID",
            )));
        }
        let document = state.document().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("genesis DID document derivation failed").with_source(error),
            )
        })?;
        let directory = self.plc_directory.as_deref().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("PLC directory not configured"))
        })?;
        let resolver = self.identity_resolver.as_deref().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("identity resolver not configured"))
        })?;
        let mut resolver = resolver.lock().map_err(|_| {
            PdsContextError::Internal(ServerFailure::new("identity resolver mutex poisoned"))
        })?;
        let observed_before_submit = resolver.resolve_did(&did).ok();
        let observed = if observed_before_submit
            .as_ref()
            .is_some_and(|observed| observed.raw() == document.raw())
        {
            document.clone()
        } else {
            let submit_result = directory.submit_operation(&did, &operation);
            crash_account_creation_at("SubmitPublishedBeforeStage");
            if submit_result.is_ok()
                && intent.stage == crate::persistent_state::PlcGenesisStage::Prepared
            {
                self.store
                    .advance_pending_plc_genesis(
                        handle.as_str(),
                        crate::persistent_state::PlcGenesisStage::Submitted,
                        None,
                    )
                    .map_err(|error| {
                        PdsContextError::Internal(
                            ServerFailure::new("submitted PLC genesis persistence failed")
                                .with_source(error),
                        )
                    })?;
                crash_account_creation_at("SubmittedStored");
            }
            match resolver.resolve_did(&did) {
                Ok(observed) => {
                    crash_account_creation_at("ObservationBeforeStage");
                    observed
                }
                Err(observation_error) => {
                    return Err(PdsContextError::Internal(
                        ServerFailure::new("PLC publication observation failed").with_source(
                            PlcPublicationFailure {
                                submission: submit_result.err(),
                                observation: observation_error,
                            },
                        ),
                    ));
                }
            }
        };
        if observed.raw() != document.raw() {
            return Err(PdsContextError::Internal(ServerFailure::new(
                "observed PLC genesis document differs from submitted operation",
            )));
        }
        if intent.stage != crate::persistent_state::PlcGenesisStage::KeyBound {
            self.store
                .advance_pending_plc_genesis(
                    handle.as_str(),
                    crate::persistent_state::PlcGenesisStage::Observed,
                    None,
                )
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("observed PLC genesis persistence failed")
                            .with_source(error),
                    )
                })?;
            crash_account_creation_at("ObservedStored");
        }
        self.pending_account_keys.insert(
            did.as_str().to_owned(),
            PendingAccountRepositoryKey {
                prepared,
                document,
                durable_genesis: true,
            },
        );
        Ok(did)
    }

    pub(crate) fn issue_session_pair_for_did_str(
        &mut self,
        did: &str,
    ) -> Result<(String, String), PdsContextError> {
        let access_jwt = self
            .token_issuer
            .issue_access(did, AuthScope::Full)
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new("access token issuance failed").with_source(e),
                )
            })?;
        let refresh_jwt = self.token_issuer.issue_refresh(did).map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new("refresh token issuance failed").with_source(e),
            )
        })?;
        let access_key = session_store_key(&access_jwt)
            .map_err(crate::content_hash::internal("session key digest failed"))?;
        let refresh_key = session_store_key(&refresh_jwt)
            .map_err(crate::content_hash::internal("session key digest failed"))?;
        let access_json = JsonValue::Obj(vec![
            ("did".into(), JsonValue::Str(did.to_owned())),
            (
                "pairedTokenHash".into(),
                JsonValue::Str(refresh_key.clone()),
            ),
        ]);
        let refresh_json = JsonValue::Obj(vec![
            ("did".into(), JsonValue::Str(did.to_owned())),
            ("pairedTokenHash".into(), JsonValue::Str(access_key.clone())),
        ]);
        let access_bytes = json_encode(&access_json).map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new("access session encoding failed").with_source(e),
            )
        })?;
        let refresh_bytes = json_encode(&refresh_json).map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new("refresh session encoding failed").with_source(e),
            )
        })?;
        self.store
            .put_session_pair(&access_key, &access_bytes, &refresh_key, &refresh_bytes)
            .map_err(|e| {
                PdsContextError::Internal(
                    ServerFailure::new("session pair persistence failed").with_source(e),
                )
            })?;
        Ok((access_jwt, refresh_jwt))
    }

    pub(crate) fn get_session_json(&self, did: &str) -> Result<JsonValue, PdsContextError> {
        let did_obj = Did::new(did).map_err(|_| PdsContextError::Unauthorized)?;
        let account = self
            .load_account(did_obj.as_str())?
            .ok_or(PdsContextError::NotFound)?;
        let mut fields = vec![
            (
                "did".into(),
                JsonValue::Str(account.did.as_str().to_owned()),
            ),
            (
                "handle".into(),
                JsonValue::Str(account.handle.as_str().to_owned()),
            ),
        ];
        if let Some(email) = &account.email {
            fields.push(("email".into(), JsonValue::Str(email.clone())));
        }
        Ok(JsonValue::Obj(fields))
    }

    pub(crate) fn did_for_session_token(
        &self,
        token: &str,
        required_scope: Option<&str>,
    ) -> Result<String, PdsContextError> {
        let claims = self
            .token_issuer
            .verify(token)
            .map_err(|_| PdsContextError::Unauthorized)?;
        if required_scope.is_some_and(|expected| claims.raw_scope != expected) {
            return Err(PdsContextError::Unauthorized);
        }
        let session = self
            .store
            .get_session(
                &session_store_key(token)
                    .map_err(crate::content_hash::internal("session key digest failed"))?,
            )
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("session loading failed").with_source(error),
                )
            })?
            .ok_or(PdsContextError::Unauthorized)?;
        let stored_did = crate::contracts::parse_exact_json_bytes(&session)
            .ok()
            .and_then(|value| {
                value
                    .get("did")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
            })
            .ok_or(PdsContextError::Unauthorized)?;
        if stored_did != claims.sub {
            return Err(PdsContextError::Unauthorized);
        }
        let account = self
            .load_account(&claims.sub)?
            .ok_or(PdsContextError::Unauthorized)?;
        if account.credentials_revoked {
            return Err(PdsContextError::Unauthorized);
        }
        if !account.permits_bearer_session() {
            return Err(PdsContextError::Forbidden);
        }
        Ok(claims.sub)
    }

    pub(crate) fn delete_sessions_for_did_str(&mut self, did: &str) -> Result<(), PdsContextError> {
        self.store.delete_sessions_for_did(did).map_err(|e| {
            PdsContextError::Internal(ServerFailure::new("session deletion failed").with_source(e))
        })?;
        Ok(())
    }
}

pub(crate) use neco_atproto_server_core::state::mutation_err_to_pds as mutation_err;

impl PdsContext for PdsCore {
    fn create_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: Option<&str>,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError> {
        crate::repo_ops::create_record(
            self,
            repo,
            collection,
            rkey,
            record,
            validate_mode,
            validator,
        )
    }
    fn get_record(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::get_record(self, repo, collection, rkey)
    }
    fn put_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError> {
        crate::repo_ops::put_record(
            self,
            repo,
            collection,
            rkey,
            record,
            validate_mode,
            validator,
        )
    }
    fn delete_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<(), PdsContextError> {
        crate::repo_ops::delete_record(self, repo, collection, rkey)
    }
    fn list_records(
        &self,
        repo: &Did,
        collection: &str,
        limit: Option<usize>,
        cursor: Option<&str>,
        reverse: bool,
    ) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::list_records(self, repo, collection, limit, cursor, reverse)
    }
    fn list_repository_dids(&self) -> Result<Vec<Did>, PdsContextError> {
        let all = self.store.all_accounts().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("accounts loading failed").with_source(error),
            )
        })?;
        let mut repositories = Vec::with_capacity(all.len());
        for bytes in all {
            repositories.push(Self::decode_account_bytes(&bytes)?.did);
        }
        repositories.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(repositories)
    }
    fn list_notifications(
        &self,
        did: &Did,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<JsonValue, PdsContextError> {
        if limit == 0 {
            return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                "notification limit must be positive",
            )));
        }
        let persistent = self.repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("notification state lock failed").with_source(error),
            )
        })?;
        let mut notifications = persistent
            .get_notifications(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("notification loading failed").with_source(error),
                )
            })?;
        notifications.sort_by(|left, right| {
            right
                .indexed_at
                .cmp(&left.indexed_at)
                .then_with(|| right.uri.cmp(&left.uri))
        });
        let start = match cursor {
            None => 0,
            Some(cursor) => notifications
                .iter()
                .position(|notification| notification.identity() == cursor)
                .map(|index| index + 1)
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "notification cursor is invalid",
                    ))
                })?,
        };
        let has_next = start.saturating_add(limit) < notifications.len();
        let page = notifications
            .into_iter()
            .skip(start)
            .take(limit)
            .collect::<Vec<_>>();
        let next = has_next
            .then(|| {
                page.last()
                    .map(crate::persistent_state::StoredNotification::identity)
            })
            .flatten();
        let mut values = Vec::with_capacity(page.len());
        for notification in page {
            let record = crate::contracts::parse_exact_json_bytes(&notification.record).map_err(
                |error| {
                    PdsContextError::Internal(
                        ServerFailure::new("notification record decoding failed")
                            .with_source(error),
                    )
                },
            )?;
            let mut fields = vec![
                ("uri".to_owned(), JsonValue::Str(notification.uri)),
                ("cid".to_owned(), JsonValue::Str(notification.cid)),
                (
                    "author".to_owned(),
                    JsonValue::Obj(vec![
                        ("did".to_owned(), JsonValue::Str(notification.actor_did)),
                        (
                            "handle".to_owned(),
                            JsonValue::Str(notification.actor_handle),
                        ),
                    ]),
                ),
                ("reason".to_owned(), JsonValue::Str(notification.reason)),
                ("record".to_owned(), record),
                ("isRead".to_owned(), JsonValue::Bool(notification.is_read)),
                (
                    "indexedAt".to_owned(),
                    JsonValue::Str(notification.indexed_at),
                ),
            ];
            if let Some(subject) = notification.reason_subject {
                fields.push(("reasonSubject".to_owned(), JsonValue::Str(subject)));
            }
            values.push(JsonValue::Obj(fields));
        }
        let mut output = vec![("notifications".to_owned(), JsonValue::Arr(values))];
        if let Some(cursor) = next {
            output.push(("cursor".to_owned(), JsonValue::Str(cursor)));
        }
        Ok(JsonValue::Obj(output))
    }

    fn upload_blob_typed(
        &mut self,
        data: &[u8],
        mime: &str,
    ) -> Result<UploadBlobOutput, PdsContextError> {
        crate::blob_ops::upload_blob_typed(self, data, mime)
    }
    fn get_blob_typed(&self, cid: &Cid) -> Result<Vec<u8>, PdsContextError> {
        crate::blob_ops::get_blob_typed(self, cid)
    }

    fn resolve_handle_typed(&self, handle: &Handle) -> Result<Did, PdsContextError> {
        crate::repo_ops::resolve_handle_typed(self, handle)
    }

    fn describe_repo_typed(&self, repo: &str) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::describe_repo_typed(self, repo)
    }

    fn apply_writes_typed(
        &mut self,
        input: ApplyWritesInput,
    ) -> Result<ApplyWritesOutput, RepositoryOperationFailure> {
        crate::repo_ops::apply_writes_typed(self, input)
    }
    fn sync_get_record_typed(
        &self,
        input: &SyncGetRecordInput,
    ) -> Result<(Vec<u8>, RecordProofOutcome), RepositoryOperationFailure> {
        crate::repo_ops::sync_get_record_typed(self, input)
    }
    fn get_repo_typed(&self, did: &Did) -> Result<Vec<u8>, PdsContextError> {
        crate::repo_ops::get_repo_typed(self, did)
    }

    fn validate_handle(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::validate_handle(self, input)
    }
    fn check_handle_uniqueness(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::check_handle_uniqueness(self, input)
    }
    fn generate_did(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::generate_did(self, input)
    }
    fn hash(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::hash(self, input)
    }
    fn store_account(&mut self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::store_account(self, input)
    }
    fn verify_invite_code(&self, code: Option<&str>) -> Result<(), PdsContextError> {
        let metadata = self.metadata_store().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("metadata store access failed").with_source(error),
            )
        })?;
        crate::admin::verify_invite_code_in_store(
            metadata.as_ref(),
            self.admin_config.invite_code_required,
            code,
        )
    }
    fn validate_credentials(&mut self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::validate_credentials(self, input)
    }
    fn get_account(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::account::get_account(self, input)
    }

    fn get_session_info(&self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::get_session_info(self, input)
    }
    fn issue_session_pair(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::issue_session_pair(self, input)
    }
    fn issue_session_pair_for_did(
        &mut self,
        input: &JsonValue,
    ) -> Result<JsonValue, PdsContextError> {
        crate::session::issue_session_pair_for_did(self, input)
    }
    fn delete_sessions_for_did(&mut self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::delete_sessions_for_did(self, input)
    }
    fn get_session_account_json(
        &mut self,
        input: &JsonValue,
    ) -> Result<JsonValue, PdsContextError> {
        crate::session::get_session_account_json(self, input)
    }

    fn describe_server(&self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::session::describe_server(self, input)
    }
    fn resolve_handle(&self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::resolve_handle(self, input)
    }

    fn get_blob(&self, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::blob_ops::get_blob(self, input)
    }
    fn get_repo(&self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::repo_ops::get_repo(self, input)
    }
    fn upload_blob(&mut self, input: JsonValue) -> Result<JsonValue, PdsContextError> {
        crate::blob_ops::upload_blob(self, input)
    }

    fn extension(&self, type_id: TypeId) -> Option<&(dyn Any + Send + Sync)> {
        self.extensions.get(&type_id).map(|b| b.as_ref())
    }
    fn extension_mut(&mut self, type_id: TypeId) -> Option<&mut (dyn Any + Send + Sync)> {
        self.extensions.get_mut(&type_id).map(|b| b.as_mut())
    }
}
