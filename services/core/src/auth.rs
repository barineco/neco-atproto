//! Bearer token 認証の最小境界。

use neco_atproto_xrpc::server::{AuthInfo, XrpcErrorResponse};

/// Bearer token を検証する trait。
///
/// PDS 実装者が JWT 検証などを提供する。
pub trait TokenValidator: Send + Sync {
    /// token 文字列を検証し、成功時は [`AuthInfo`] を返す。
    fn validate(&self, token: &str) -> Result<AuthInfo, XrpcErrorResponse>;
}

/// Authorization header の値を検証し、
/// Bearer token を `AuthInfo` に変換する。
pub fn authorize_bearer_header(
    validator: &dyn TokenValidator,
    header: Option<&str>,
) -> Result<AuthInfo, XrpcErrorResponse> {
    let header_str = match header {
        Some(value) => value,
        None => {
            return Err(XrpcErrorResponse {
                status: 401,
                error: Some("AuthenticationRequired".into()),
                message: Some("Authorization header missing".into()),
            });
        }
    };

    let token = match header_str.strip_prefix("Bearer ") {
        Some(token) => token,
        None => {
            return Err(XrpcErrorResponse {
                status: 401,
                error: Some("AuthenticationRequired".into()),
                message: Some("Expected Bearer token".into()),
            });
        }
    };

    validator.validate(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_xrpc::server::AuthScope;

    struct MockValidator;

    impl TokenValidator for MockValidator {
        fn validate(&self, token: &str) -> Result<AuthInfo, XrpcErrorResponse> {
            if token == "valid-token" {
                Ok(AuthInfo {
                    did: "did:plc:test123".into(),
                    scope: AuthScope::Full,
                })
            } else {
                Err(XrpcErrorResponse {
                    status: 401,
                    error: Some("InvalidToken".into()),
                    message: Some("Token verification failed".into()),
                })
            }
        }
    }

    #[test]
    fn authorize_header_accepts_valid_bearer_token() {
        let validator = MockValidator;
        let auth = authorize_bearer_header(&validator, Some("Bearer valid-token")).expect("auth");
        assert_eq!(auth.did, "did:plc:test123");
    }

    #[test]
    fn authorize_header_rejects_missing_header() {
        let validator = MockValidator;
        let err =
            authorize_bearer_header(&validator, None).expect_err("missing header should fail");
        assert_eq!(err.status, 401);
        assert_eq!(err.error.as_deref(), Some("AuthenticationRequired"));
    }

    #[test]
    fn authorize_header_rejects_non_bearer_value() {
        let validator = MockValidator;
        let err = authorize_bearer_header(&validator, Some("Basic test"))
            .expect_err("scheme should fail");
        assert_eq!(err.status, 401);
        assert_eq!(err.message.as_deref(), Some("Expected Bearer token"));
    }
}
