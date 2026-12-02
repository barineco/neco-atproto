use crate::error::DatumError;
use crate::snapshot::SchemaIdentity;

pub trait IndexSchema: Send + Sync {
    fn index_name(&self) -> &str;
    fn collection(&self) -> &str;
    fn version(&self) -> &str;
    fn identity(&self) -> SchemaIdentity {
        SchemaIdentity::new(self.collection(), self.index_name(), self.version())
    }
    fn extract_keys(&self, rkey: &str, record_bytes: &[u8]) -> Result<Vec<Vec<u8>>, DatumError>;
    fn extract_hash_keys(
        &self,
        _rkey: &str,
        _record_bytes: &[u8],
    ) -> Result<Vec<Vec<u8>>, DatumError> {
        Ok(Vec::new())
    }
}
