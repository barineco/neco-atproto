pub mod client;
pub mod dpop;
pub(crate) mod http;
pub mod metadata;
#[cfg(feature = "test-fixtures")]
pub mod service;
#[cfg(not(feature = "test-fixtures"))]
pub(crate) mod service;

use std::fmt;

use crate::storage_ports::StorageError;

#[derive(Debug)]
pub struct OAuthAsError {
    pub status: u16,
    pub code: &'static str,
    pub operation: &'static str,
    pub violated_condition: String,
    pub dpop_nonce: Option<String>,
    pub www_authenticate: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl OAuthAsError {
    pub fn new(
        status: u16,
        code: &'static str,
        operation: &'static str,
        violated_condition: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            operation,
            violated_condition: violated_condition.into(),
            dpop_nonce: None,
            www_authenticate: None,
            source: None,
        }
    }

    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub fn with_dpop_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.dpop_nonce = Some(nonce.into());
        self
    }

    pub fn with_www_authenticate(mut self, header: impl Into<String>) -> Self {
        self.www_authenticate = Some(header.into());
        self
    }

    pub(crate) fn storage(operation: &'static str, source: StorageError) -> Self {
        Self::new(500, "server_error", operation, source.to_string()).with_source(source)
    }

    pub fn use_dpop_nonce_as(operation: &'static str, nonce: String) -> Self {
        Self::new(
            400,
            "use_dpop_nonce",
            operation,
            "valid DPoP nonce is required for authorization server request",
        )
        .with_dpop_nonce(nonce)
    }

    pub fn use_dpop_nonce_resource(operation: &'static str, nonce: String) -> Self {
        Self::new(
            401,
            "use_dpop_nonce",
            operation,
            "valid DPoP nonce is required for resource request",
        )
        .with_dpop_nonce(nonce)
        .with_www_authenticate("DPoP error=\"use_dpop_nonce\"")
    }

    pub fn invalid_dpop_proof(
        operation: &'static str,
        violated_condition: impl Into<String>,
    ) -> Self {
        Self::new(400, "invalid_dpop_proof", operation, violated_condition)
    }

    pub fn invalid_token(operation: &'static str, violated_condition: impl Into<String>) -> Self {
        Self::new(401, "invalid_token", operation, violated_condition)
            .with_www_authenticate("DPoP error=\"invalid_token\"")
    }
}

impl fmt::Display for OAuthAsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OAuth AS {} failed ({}): {}",
            self.operation, self.code, self.violated_condition
        )
    }
}

impl std::error::Error for OAuthAsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

pub(crate) fn random_base64url_token(operation: &'static str) -> Result<String, OAuthAsError> {
    let secret = neco_secp::SecretKey::generate().map_err(|err| {
        OAuthAsError::new(500, "server_error", operation, "entropy generation failed")
            .with_source(err)
    })?;
    Ok(neco_base64::encode_url(&secret.to_bytes()))
}

pub(crate) fn sha256_base64url(
    operation: &'static str,
    input: &[u8],
) -> Result<String, OAuthAsError> {
    let digest = neco_sha2::Sha256::digest(input).map_err(|err| {
        OAuthAsError::new(500, "server_error", operation, "SHA-256 computation failed")
            .with_source(err)
    })?;
    Ok(neco_base64::encode_url(&digest))
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_ports::StorageErrorKind;
    use std::error::Error;

    #[test]
    fn oauth_as_error_preserves_underlying_storage_source() {
        let storage_err = StorageError::new(
            "get_kv",
            "oauth_tokens",
            StorageErrorKind::Database,
            "corrupted entry",
        );
        let err = OAuthAsError::storage("exchange_code", storage_err);
        assert_eq!(err.status, 500);
        assert_eq!(err.code, "server_error");
        let source = err.source().expect("source must be preserved");
        assert!(source.to_string().contains("corrupted entry"));
    }
}
