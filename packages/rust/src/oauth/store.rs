use std::fmt;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OAuthStoreSlot {
    Pending,
    Active,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OAuthStoreKey {
    pub(super) slot: OAuthStoreSlot,
    pub(super) identity: String,
}
impl OAuthStoreKey {
    pub fn slot(&self) -> OAuthStoreSlot {
        self.slot
    }
    pub fn opaque_id(&self) -> &str {
        &self.identity
    }
    pub(crate) fn active() -> Self {
        Self {
            slot: OAuthStoreSlot::Active,
            identity: "active".into(),
        }
    }
}
#[derive(Clone)]
pub struct OAuthStoredBytes(Vec<u8>);
impl OAuthStoredBytes {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, OAuthStoreFailure> {
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(OAuthStoreFailure::invalid_bytes());
        }
        Ok(Self(bytes))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for OAuthStoredBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthStoredBytes")
            .field("byte_count", &self.0.len())
            .finish()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthStoreOperation {
    Load,
    Save,
    Remove,
    Decode,
    Encode,
}
#[derive(Clone, Debug)]
pub struct OAuthStoreFailure {
    pub(super) operation: OAuthStoreOperation,
    pub(super) io_kind: Option<std::io::ErrorKind>,
}
impl OAuthStoreFailure {
    pub fn io(operation: OAuthStoreOperation, kind: std::io::ErrorKind) -> Self {
        Self {
            operation,
            io_kind: Some(kind),
        }
    }
    pub fn invalid_bytes() -> Self {
        Self {
            operation: OAuthStoreOperation::Decode,
            io_kind: None,
        }
    }
}
impl fmt::Display for OAuthStoreFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OAuth store {:?} {:?}", self.operation, self.io_kind)
    }
}
impl std::error::Error for OAuthStoreFailure {}
pub trait OAuthSessionStore {
    fn load(&mut self, key: &OAuthStoreKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure>;
    fn save(
        &mut self,
        key: &OAuthStoreKey,
        bytes: &OAuthStoredBytes,
    ) -> Result<(), OAuthStoreFailure>;
    fn remove(&mut self, key: &OAuthStoreKey) -> Result<(), OAuthStoreFailure>;
}
