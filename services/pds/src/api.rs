//! PDS の永続化・認証トークン・パスワード検証・署名操作を担うモジュール。
//! サーバー起動は [`crate::PdsApp`]、トークン発行と検証は [`PdsTokenIssuer`]、
//! コミットおよび PLC 署名は [`PdsSigningKey`] が提供する。

use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use std::io;
use std::path::Path;

use crate::contracts::encode_exact_json_bytes as json_encode;
use crate::core::{PdsError, TokenPart};
use neco_argon2::{argon2id_hash_encoded, argon2id_verify, Argon2Params};
use neco_atproto_identity::did_key::{encode_did_key, KeyAlgorithm, ParsedDidKey};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::PlcSigner;
use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner, VerifiedUnsignedCommit};
use neco_atproto_xrpc::server::AuthScope;
use neco_base64::{decode_url, encode_url};
use neco_secp::SecretKey;
use neco_sha2::Hmac;
use necoherence::exact_json::JsonValue;

/// tmp file からの rename で atomic に書き込む。親ディレクトリも生成する。
/// rename 成功時点で path は data または旧内容を指し、半端な書き込みは観測されない。
pub fn atomic_write(
    path: &Path,
    data: &[u8],
) -> Result<(), neco_atproto_repo::durable::DurableWriteFailure> {
    neco_atproto_repo::durable::write_durably(path, data)
}

/// Unix で owner のみ読み書き可能に権限制限する。非 Unix では no-op。
#[cfg(unix)]
pub fn restrict_owner_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
pub fn restrict_owner_only(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// JWT claims 返却型 (access / refresh 両用)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdsTokenClaims {
    pub sub: String,
    pub scope: AuthScope,
    pub raw_scope: String,
    pub iat: u64,
    pub exp: u64,
}

/// JWT の発行と検証を担う wrapper。access 2h、refresh 90d。
#[derive(Clone)]
pub struct PdsTokenIssuer {
    signing_key: [u8; 32],
    access_lifetime_secs: u64,
    refresh_lifetime_secs: u64,
}

impl PdsTokenIssuer {
    pub fn new(signing_key: [u8; 32]) -> Self {
        Self {
            signing_key,
            access_lifetime_secs: 7200,
            refresh_lifetime_secs: 7_776_000,
        }
    }

    pub fn issue_access(&self, did: &str, scope: AuthScope) -> Result<String, PdsError> {
        let now = pds_current_timestamp().map_err(|cause| {
            PdsError::Internal(
                ServerFailure::new("issue_access", "system clock before Unix epoch")
                    .with_source(cause),
            )
        })?;
        encode_jwt_hs256(
            &self.signing_key,
            did,
            &scope.to_string(),
            now,
            now + self.access_lifetime_secs,
        )
    }

    pub fn issue_refresh(&self, did: &str) -> Result<String, PdsError> {
        let now = pds_current_timestamp().map_err(|cause| {
            PdsError::Internal(
                ServerFailure::new("issue_refresh", "system clock before Unix epoch")
                    .with_source(cause),
            )
        })?;
        encode_jwt_hs256(
            &self.signing_key,
            did,
            "refresh",
            now,
            now + self.refresh_lifetime_secs,
        )
    }

    pub fn verify(&self, token: &str) -> Result<PdsTokenClaims, PdsError> {
        let now = pds_current_timestamp().map_err(|cause| {
            PdsError::Internal(
                ServerFailure::new("verify", "system clock before Unix epoch").with_source(cause),
            )
        })?;
        let claims = verify_jwt_hs256(&self.signing_key, token, now)?;
        let scope = match claims.raw_scope.as_str() {
            "full" | "refresh" => AuthScope::Full,
            "transitional" => AuthScope::Transitional,
            _ => {
                return Err(PdsError::TokenInvalid {
                    part: TokenPart::Scope,
                    source: None,
                })
            }
        };
        Ok(PdsTokenClaims { scope, ..claims })
    }

    pub(crate) fn issue_account_delete(
        &self,
        did: &str,
        issued_at: u64,
        request_revision: u64,
    ) -> Result<String, PdsError> {
        let bytes =
            format!("account-delete-token-v1\u{1f}{did}\u{1f}{issued_at}\u{1f}{request_revision}");
        let mac = Hmac::mac(&self.signing_key, bytes.as_bytes()).map_err(token_mac_failure)?;
        Ok(encode_url(&mac))
    }

    pub(crate) fn issue_plc_operation(
        &self,
        did: &str,
        issued_at: u64,
        request_revision: u64,
    ) -> Result<String, PdsError> {
        let bytes =
            format!("plc-operation-token-v1\u{1f}{did}\u{1f}{issued_at}\u{1f}{request_revision}");
        let mac = Hmac::mac(&self.signing_key, bytes.as_bytes()).map_err(token_mac_failure)?;
        Ok(encode_url(&mac))
    }
}

fn token_mac_failure(cause: neco_sha2::Sha256Error) -> PdsError {
    PdsError::Internal(
        ServerFailure::new("token_mac_failure", "token MAC failed").with_source(cause),
    )
}

fn token_text_from_bytes(bytes: Vec<u8>) -> Result<String, PdsError> {
    String::from_utf8(bytes).map_err(|source| PdsError::TokenIssue {
        source: Box::new(source),
    })
}

fn encode_jwt_hs256_with<E, F>(
    key: &[u8; 32],
    sub: &str,
    scope: &str,
    iat: u64,
    exp: u64,
    encode: F,
) -> Result<String, PdsError>
where
    F: FnOnce(&JsonValue) -> Result<Vec<u8>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let header = r#"{"alg":"HS256","typ":"JWT"}"#;
    let payload = JsonValue::Obj(vec![
        ("sub".into(), JsonValue::Str(sub.into())),
        ("scope".into(), JsonValue::Str(scope.into())),
        ("iat".into(), JsonValue::Int((iat).into())),
        ("exp".into(), JsonValue::Int((exp).into())),
    ]);
    let payload_bytes = encode(&payload).map_err(|source| PdsError::TokenIssue {
        source: Box::new(source),
    })?;
    let payload_str = token_text_from_bytes(payload_bytes)?;

    let h64 = encode_url(header.as_bytes());
    let p64 = encode_url(payload_str.as_bytes());
    let signing_input = format!("{h64}.{p64}");

    let sig = Hmac::mac(key, signing_input.as_bytes()).map_err(token_mac_failure)?;
    Ok(format!("{signing_input}.{}", encode_url(&sig)))
}

fn encode_jwt_hs256(
    key: &[u8; 32],
    sub: &str,
    scope: &str,
    iat: u64,
    exp: u64,
) -> Result<String, PdsError> {
    encode_jwt_hs256_with(key, sub, scope, iat, exp, json_encode)
}

fn constant_time_eq_32(actual: &[u8], expected: &[u8; 32]) -> bool {
    let mut diff = if actual.len() == expected.len() {
        0u8
    } else {
        1u8
    };
    for (index, expected_byte) in expected.iter().enumerate() {
        let actual_byte = actual.get(index).copied().unwrap_or(0);
        diff |= core::hint::black_box(actual_byte ^ *expected_byte);
    }
    core::hint::black_box(diff) == 0
}

fn verify_jwt_hs256(key: &[u8; 32], token: &str, now: u64) -> Result<PdsTokenClaims, PdsError> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header_b64, payload_b64, sig_b64] = parts.as_slice() else {
        return Err(PdsError::TokenInvalid {
            part: TokenPart::Structure,
            source: None,
        });
    };
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = decode_url(sig_b64).map_err(|source| PdsError::TokenInvalid {
        part: TokenPart::Signature,
        source: Some(Box::new(source)),
    })?;
    let expected = Hmac::mac(key, signing_input.as_bytes()).map_err(token_mac_failure)?;
    if !constant_time_eq_32(sig.as_slice(), &expected) {
        return Err(PdsError::TokenInvalid {
            part: TokenPart::Signature,
            source: None,
        });
    }
    let payload_bytes = decode_url(payload_b64).map_err(|source| PdsError::TokenInvalid {
        part: TokenPart::Payload,
        source: Some(Box::new(source)),
    })?;
    let payload = crate::contracts::parse_exact_json_bytes(&payload_bytes).map_err(|source| {
        PdsError::TokenInvalid {
            part: TokenPart::Payload,
            source: Some(Box::new(source)),
        }
    })?;

    let sub = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .ok_or(PdsError::TokenInvalid {
            part: TokenPart::Claim("sub"),
            source: None,
        })?
        .to_owned();
    let raw_scope = payload
        .get("scope")
        .and_then(|v| v.as_str())
        .ok_or(PdsError::TokenInvalid {
            part: TokenPart::Claim("scope"),
            source: None,
        })?
        .to_owned();
    let iat = payload
        .get("iat")
        .and_then(|v| v.as_u64())
        .ok_or(PdsError::TokenInvalid {
            part: TokenPart::Claim("iat"),
            source: None,
        })?;
    let exp = payload
        .get("exp")
        .and_then(|v| v.as_u64())
        .ok_or(PdsError::TokenInvalid {
            part: TokenPart::Claim("exp"),
            source: None,
        })?;

    if now >= exp {
        return Err(PdsError::TokenExpired);
    }

    Ok(PdsTokenClaims {
        sub,
        scope: AuthScope::Full,
        raw_scope,
        iat,
        exp,
    })
}

pub fn pds_current_timestamp_at(
    now: std::time::SystemTime,
) -> Result<u64, std::time::SystemTimeError> {
    now.duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
}

/// 現在の Unix 秒タイムスタンプ。
pub fn pds_current_timestamp() -> Result<u64, std::time::SystemTimeError> {
    pds_current_timestamp_at(std::time::SystemTime::now())
}

/// argon2id でパスワードをハッシュ化し PHC 文字列を返す。
pub fn pds_password_hash(password: &[u8]) -> String {
    argon2id_hash_encoded(password, Argon2Params::default())
}

/// argon2id PHC 文字列とパスワードを照合する。
pub fn pds_password_verify(encoded: &str, password: &[u8]) -> bool {
    argon2id_verify(encoded, password)
}

/// PDS の署名鍵。commit 署名と PLC rotation を兼ねる。
#[derive(Clone)]
pub struct PdsSigningKey {
    secret: SecretKey,
    key: ParsedDidKey,
    did_key: String,
}

impl std::fmt::Debug for PdsSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PdsSigningKey")
            .field("key", &self.key)
            .field("did_key", &self.did_key)
            .finish()
    }
}

impl PdsSigningKey {
    /// 新しい secp256k1 鍵ペアを生成する。
    pub fn generate() -> Result<Self, PdsError> {
        let secret = SecretKey::generate().map_err(|cause| {
            PdsError::Internal(
                ServerFailure::new("generate", "secp keygen failed").with_source(cause),
            )
        })?;
        Self::from_secret(secret)
    }

    /// 既存の秘密鍵バイト列から構築する。
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, PdsError> {
        let secret = SecretKey::from_bytes(bytes).map_err(|cause| {
            PdsError::Internal(ServerFailure::new("from_bytes", "bad key bytes").with_source(cause))
        })?;
        Self::from_secret(secret)
    }

    fn from_secret(secret: SecretKey) -> Result<Self, PdsError> {
        let pk = secret.public_key().map_err(|cause| {
            PdsError::Internal(
                ServerFailure::new("from_secret", "pubkey derive failed").with_source(cause),
            )
        })?;
        let compressed = pk.to_sec1_bytes();
        let key =
            ParsedDidKey::new(KeyAlgorithm::Secp256k1, &compressed).map_err(PdsError::Identity)?;
        let did_key = encode_did_key(&key);
        Ok(Self {
            secret,
            key,
            did_key,
        })
    }

    /// `did:key:z...` 形式の公開鍵 DID を返す。
    pub fn did_key(&self) -> &str {
        &self.did_key
    }

    #[cfg(test)]
    fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    fn ecdsa(&self, h: [u8; 32]) -> Result<[u8; 64], neco_secp::SecpError> {
        self.secret.sign_ecdsa_prehash(h).map(|s| s.to_bytes())
    }
}

impl CommitSigner for PdsSigningKey {
    fn sign(&self, unsigned_commit: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
        self.ecdsa(
            unsigned_commit
                .prehash()
                .map_err(CommitSignError::Prehash)?,
        )
        .map_err(CommitSignError::K256)
    }

    fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        self.ecdsa(prehash).map_err(CommitSignError::K256)
    }
}

impl PlcSigner for PdsSigningKey {
    fn sign(&self, h: &[u8; 32]) -> Result<[u8; 64], IdentityFailure> {
        self.ecdsa(*h).map_err(|cause| {
            IdentityFailure::new(
                IdentityFailureKind::Signature,
                "pds_identity",
                "services/pds/src/api.rs",
                "identity",
                "PlcSignatureInvalid",
            )
            .with_source(cause)
        })
    }
    fn did_key(&self) -> &str {
        &self.did_key
    }
}

/// secp256k1 秘密鍵バイト列から `did:key:z...` 文字列を導出する。
pub fn pds_secp256k1_did_key(secret_bytes: [u8; 32]) -> Result<String, PdsError> {
    PdsSigningKey::from_bytes(secret_bytes).map(|k| k.did_key().to_owned())
}

#[cfg(test)]
mod crypto_tests {
    use super::*;

    #[test]
    fn token_issuer_roundtrip_access() {
        let issuer = PdsTokenIssuer::new([0xAB; 32]);
        let token = issuer
            .issue_access("did:plc:test", AuthScope::Full)
            .unwrap();
        let claims = issuer.verify(&token).unwrap();
        assert_eq!(claims.sub, "did:plc:test");
        assert_eq!(claims.scope, AuthScope::Full);
    }

    #[test]
    fn token_issuer_roundtrip_refresh() {
        let issuer = PdsTokenIssuer::new([0xCD; 32]);
        let token = issuer.issue_refresh("did:plc:bob").unwrap();
        let claims = issuer.verify(&token).unwrap();
        assert_eq!(claims.sub, "did:plc:bob");
    }

    #[test]
    fn token_issuer_wrong_key_rejected() {
        let a = PdsTokenIssuer::new([0x11; 32]);
        let b = PdsTokenIssuer::new([0x22; 32]);
        let token = a.issue_access("did:plc:test", AuthScope::Full).unwrap();
        assert!(matches!(
            b.verify(&token),
            Err(PdsError::TokenInvalid { .. })
        ));
    }

    #[test]
    fn password_hash_and_verify() {
        let hash = pds_password_hash(b"hunter2");
        assert!(pds_password_verify(&hash, b"hunter2"));
        assert!(!pds_password_verify(&hash, b"wrong"));
    }

    #[test]
    fn signing_key_generates_did_key() {
        let key = PdsSigningKey::generate().unwrap();
        assert!(
            key.did_key().starts_with("did:key:z"),
            "did_key = {}",
            key.did_key()
        );
    }

    #[test]
    fn signing_key_from_bytes_roundtrip() {
        let key = PdsSigningKey::from_bytes([0x33; 32]).unwrap();
        let key2 = PdsSigningKey::from_bytes(key.secret_bytes()).unwrap();
        assert_eq!(key.did_key(), key2.did_key());
    }

    #[test]
    fn signing_key_sign_via_commit_signer() {
        let key = PdsSigningKey::from_bytes([0x44; 32]).unwrap();
        let commit = neco_atproto_repo::UnsignedCommitData::new(
            "did:plc:test".to_owned(),
            "3k7c4o5j7z2ab".to_owned(),
            neco_atproto_core::Cid::new(
                neco_cid::Cid::compute(neco_cid::Codec::DagCbor, b"data")
                    .expect("CID")
                    .to_multibase(neco_cid::Base::Base32Lower),
            )
            .unwrap(),
            None,
        )
        .unwrap();
        let unsigned = VerifiedUnsignedCommit::new(&commit).unwrap();
        let sig = CommitSigner::sign(&key, &unsigned).unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn constant_time_eq_32_accepts_exact_and_rejects_all_bit_and_length_mismatches() {
        let expected: [u8; 32] =
            core::array::from_fn(|index| (index as u8).wrapping_mul(7).wrapping_add(3));
        assert!(constant_time_eq_32(&expected, &expected));

        for byte_index in 0..32 {
            for bit in 0..8 {
                let mut mutated = expected;
                mutated[byte_index] ^= 1u8 << bit;
                assert!(
                    !constant_time_eq_32(&mutated, &expected),
                    "bit {bit} at byte {byte_index} must be rejected"
                );
            }
        }

        assert!(!constant_time_eq_32(&[], &expected));
        assert!(!constant_time_eq_32(&expected[..31], &expected));
        let mut extended = expected.to_vec();
        extended.push(0);
        assert!(!constant_time_eq_32(&extended, &expected));
    }

    #[test]
    fn verify_jwt_hs256_rejects_any_signature_byte_mutation_and_length_change() {
        let key = [0x5Au8; 32];
        let token = encode_jwt_hs256(&key, "did:plc:alice", "com.atproto.access", 1_000, 2_000)
            .expect("sign token");
        let claims = verify_jwt_hs256(&key, &token, 1_500).expect("valid token");
        assert_eq!(claims.sub, "did:plc:alice");

        let parts: Vec<&str> = token.split('.').collect();
        let original_sig = decode_url(parts[2]).expect("decode signature");
        assert_eq!(original_sig.len(), 32);

        for byte_index in 0..32 {
            let mut tampered = original_sig.clone();
            tampered[byte_index] ^= 0x01;
            let bad_token = format!("{}.{}.{}", parts[0], parts[1], encode_url(&tampered));
            assert!(matches!(
                verify_jwt_hs256(&key, &bad_token, 1_500),
                Err(PdsError::TokenInvalid { .. })
            ));
        }

        let short_token = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            encode_url(&original_sig[..31])
        );
        assert!(matches!(
            verify_jwt_hs256(&key, &short_token, 1_500),
            Err(PdsError::TokenInvalid { .. })
        ));

        let mut long_sig = original_sig;
        long_sig.push(0x00);
        let long_token = format!("{}.{}.{}", parts[0], parts[1], encode_url(&long_sig));
        assert!(matches!(
            verify_jwt_hs256(&key, &long_token, 1_500),
            Err(PdsError::TokenInvalid { .. })
        ));
    }

    #[test]
    fn clock_before_epoch_failure_names_condition() {
        use std::error::Error;
        let before_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        let err =
            pds_current_timestamp_at(before_epoch).expect_err("clock before Unix epoch must fail");
        assert!(err.source().is_none());
        assert_eq!(err.duration(), std::time::Duration::from_secs(1));
    }

    #[test]
    fn token_decode_failure_keeps_decode_source() {
        use std::error::Error;
        let err = verify_jwt_hs256(&[0x5Au8; 32], "a.b.!!!", 1_500)
            .expect_err("invalid signature base64 must fail");
        assert!(matches!(
            err,
            PdsError::TokenInvalid {
                part: TokenPart::Signature,
                ..
            }
        ));
        assert!(err
            .source()
            .and_then(|source| source.downcast_ref::<neco_base64::Base64Error>())
            .is_some());
    }

    #[test]
    fn token_claim_failure_names_condition() {
        use std::error::Error;
        let key = [0x5Au8; 32];
        let h64 = encode_url(br#"{"alg":"HS256","typ":"JWT"}"#);
        let p64 = encode_url(br#"{"scope":"full","iat":1000,"exp":2000}"#);
        let signing_input = format!("{h64}.{p64}");
        let sig = Hmac::mac(&key, signing_input.as_bytes()).expect("hmac");
        let token = format!("{signing_input}.{}", encode_url(&sig));
        let err = verify_jwt_hs256(&key, &token, 1_500).expect_err("missing sub must fail");
        assert!(err.source().is_none());
        assert!(matches!(
            err,
            PdsError::TokenInvalid {
                part: TokenPart::Claim("sub"),
                source: None,
            }
        ));
    }

    #[test]
    fn token_encode_failure_keeps_serde_source() {
        use std::error::Error;
        let err = encode_jwt_hs256_with(
            &[0x5Au8; 32],
            "did:plc:alice",
            "full",
            1_000,
            2_000,
            |_value| serde_json::from_str::<Vec<u8>>("not-json"),
        )
        .expect_err("injected encoder failure must fail");
        assert!(matches!(err, PdsError::TokenIssue { .. }));
        assert!(err
            .source()
            .and_then(|source| source.downcast_ref::<serde_json::Error>())
            .is_some());
    }

    #[test]
    fn token_issue_failure_keeps_utf8_source() {
        use std::error::Error;
        let err = token_text_from_bytes(vec![0xff, 0xfe]).expect_err("invalid UTF-8 must fail");
        assert!(matches!(err, PdsError::TokenIssue { .. }));
        assert!(err
            .source()
            .and_then(|source| source.downcast_ref::<std::string::FromUtf8Error>())
            .is_some());
    }
}
