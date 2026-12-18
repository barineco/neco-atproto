use neco_atproto_identity::{
    DidKeyVerifyFailure, EcdsaSignature, KeyAlgorithm, ParsedDidKey, SRule,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::oauth::{constant_time_eq, random_base64url_token, sha256_base64url, OAuthAsError};
use crate::store_adapter::PdsStoreAdapter;
use crate::write_transaction::oauth::{
    decide_issue_dpop_nonce, decide_verify_dpop_proof, oauth_refusal_to_error,
    transaction_failure_to_oauth_error,
};
use crate::write_transaction::{OAuthKeyTarget, Operation, Outcome, TransactionTarget};

const P256_PRIME: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

const P256_CURVE_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

fn u256_from_be_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0.iter().rev()) {
        *limb = u64::from_be_bytes(*chunk);
    }
    limbs
}

#[cfg(test)]
fn u256_to_be_bytes(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, &limb) in limbs.iter().rev().enumerate() {
        out[index * 8..(index + 1) * 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn u256_cmp(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
    for (ai, bi) in a.iter().rev().zip(b.iter().rev()) {
        match ai.cmp(bi) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn fp_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for ((dst, &ai), &bi) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        let sum = u128::from(ai) + u128::from(bi) + carry;
        *dst = sum as u64;
        carry = sum >> 64;
    }
    if carry != 0 || u256_cmp(&out, &P256_PRIME) != std::cmp::Ordering::Less {
        fp_sub_raw(out, P256_PRIME)
    } else {
        out
    }
}

fn fp_sub_raw(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for ((dst, &ai_raw), &bi_raw) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        let ai = u128::from(ai_raw);
        let bi = u128::from(bi_raw) + borrow;
        if ai >= bi {
            *dst = (ai - bi) as u64;
            borrow = 0;
        } else {
            *dst = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    out
}

fn fp_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    if u256_cmp(&a, &b) != std::cmp::Ordering::Less {
        fp_sub_raw(a, b)
    } else {
        fp_add(a, fp_sub_raw(P256_PRIME, b))
    }
}

fn fp_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    for &limb in b.iter().rev() {
        for bit in (0..64).rev() {
            acc = fp_add(acc, acc);
            if ((limb >> bit) & 1) == 1 {
                acc = fp_add(acc, a);
            }
        }
    }
    acc
}

fn is_valid_p256_affine_point(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> bool {
    let x = u256_from_be_bytes(x_bytes);
    let y = u256_from_be_bytes(y_bytes);
    if u256_cmp(&x, &P256_PRIME) != std::cmp::Ordering::Less
        || u256_cmp(&y, &P256_PRIME) != std::cmp::Ordering::Less
    {
        return false;
    }
    let lhs = fp_mul(y, y);
    let x2 = fp_mul(x, x);
    let x3 = fp_mul(x2, x);
    let three_x = fp_add(fp_add(x, x), x);
    let rhs = fp_add(fp_sub(x3, three_x), P256_CURVE_B);
    lhs == rhs
}

#[cfg(test)]
pub(crate) fn decompress_p256_sec1(compressed: &[u8; 33]) -> ([u8; 32], [u8; 32]) {
    let mut x_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&compressed[1..33]);
    let x = u256_from_be_bytes(&x_bytes);
    let x2 = fp_mul(x, x);
    let x3 = fp_mul(x2, x);
    let three_x = fp_add(fp_add(x, x), x);
    let rhs = fp_add(fp_sub(x3, three_x), P256_CURVE_B);

    const SQRT_EXP: [u64; 4] = [
        0x0000_0000_0000_0000,
        0x0000_0000_4000_0000,
        0x4000_0000_0000_0000,
        0x3fff_ffff_c000_0000,
    ];
    let mut y = [1u64, 0, 0, 0];
    let mut base = rhs;
    for limb in SQRT_EXP {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                y = fp_mul(y, base);
            }
            base = fp_mul(base, base);
        }
    }
    let want_odd = (compressed[0] & 1) == 1;
    let is_odd = (y[0] & 1) == 1;
    if want_odd != is_odd {
        y = fp_sub(P256_PRIME, y);
    }
    (x_bytes, u256_to_be_bytes(&y))
}

pub const DPOP_IAT_SKEW_SECS: u64 = 300;
pub const DPOP_NONCE_TTL_SECS: u64 = 300;
pub const DPOP_JTI_TTL_SECS: u64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DpopNonceNamespace {
    AuthorizationServer,
    ResourceServer,
}

impl DpopNonceNamespace {
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Self::AuthorizationServer => "as",
            Self::ResourceServer => "rs",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDpopProof {
    pub jkt: String,
    pub jti: String,
    pub iat: u64,
    pub nonce: String,
    pub ath: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDpopProof {
    pub(crate) verified: VerifiedDpopProof,
    pub(crate) nonce_claim: Option<String>,
    pub(crate) jti_key: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StoredNonce {
    pub(crate) expires_at: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StoredJti {
    pub(crate) expires_at: u64,
}

pub fn issue_dpop_nonce(
    store: &PdsStoreAdapter,
    namespace: DpopNonceNamespace,
    now: u64,
) -> Result<String, OAuthAsError> {
    let op = "issue_dpop_nonce";
    let nonce = random_base64url_token(op)?;
    let key = format!("{}:{nonce}", namespace.prefix());
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::DpopNonce(key)),
            |view| decide_issue_dpop_nonce(view, namespace, nonce.clone(), now),
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, None))?;
    match outcome {
        Outcome::Admit(issued) => Ok(issued),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn strip_url_query_and_fragment(raw: &str) -> Option<String> {
    let mut url = Url::parse(raw).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string())
}

pub struct DpopVerificationRequest<'a> {
    pub proof_jwt: &'a str,
    pub expected_method: &'a str,
    pub expected_url: &'a str,
    pub namespace: DpopNonceNamespace,
    pub expected_access_token: Option<&'a str>,
    pub now: u64,
}

fn adjust_dpop_error_for_namespace(
    namespace: DpopNonceNamespace,
    err: OAuthAsError,
    fresh_nonce: String,
) -> OAuthAsError {
    let err = match namespace {
        DpopNonceNamespace::ResourceServer => {
            if err.status == 400 {
                OAuthAsError {
                    status: 401,
                    code: "invalid_dpop_proof",
                    www_authenticate: Some("DPoP error=\"invalid_dpop_proof\"".to_owned()),
                    ..err
                }
            } else {
                err
            }
        }
        DpopNonceNamespace::AuthorizationServer => err,
    };
    err.with_dpop_nonce(fresh_nonce)
}

pub(crate) fn parse_and_verify_dpop_proof_crypto(
    op: &'static str,
    request: &DpopVerificationRequest<'_>,
) -> Result<ParsedDpopProof, OAuthAsError> {
    let parts: Vec<&str> = request.proof_jwt.split('.').collect();
    let [header_b64, claims_b64, sig_b64] = parts.as_slice() else {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP proof must be a compact 3-part JWS",
        ));
    };
    if header_b64.is_empty() || claims_b64.is_empty() || sig_b64.is_empty() {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP proof must be a compact 3-part JWS",
        ));
    }

    let header_bytes = neco_base64::decode_url_strict(header_b64).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP header base64url decoding failed")
            .with_source(err)
    })?;
    let claims_bytes = neco_base64::decode_url_strict(claims_b64).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP claims base64url decoding failed")
            .with_source(err)
    })?;
    let signature_bytes = neco_base64::decode_url_strict(sig_b64).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP signature base64url decoding failed")
            .with_source(err)
    })?;

    let header: Value = serde_json::from_slice(&header_bytes).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP header JSON decoding failed").with_source(err)
    })?;
    let claims: Value = serde_json::from_slice(&claims_bytes).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP claims JSON decoding failed").with_source(err)
    })?;

    if header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP header typ must be dpop+jwt",
        ));
    }
    if header.get("alg").and_then(Value::as_str) != Some("ES256") {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP header alg must be ES256",
        ));
    }
    let jwk = header
        .get("jwk")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            OAuthAsError::invalid_dpop_proof(op, "DPoP header jwk must be a JSON object")
        })?;
    if jwk.contains_key("d") {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk must not contain private key parameter d",
        ));
    }
    if jwk.get("kty").and_then(Value::as_str) != Some("EC")
        || jwk.get("crv").and_then(Value::as_str) != Some("P-256")
    {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk must be an EC P-256 public key",
        ));
    }
    let x_str = jwk
        .get("x")
        .and_then(Value::as_str)
        .ok_or_else(|| OAuthAsError::invalid_dpop_proof(op, "DPoP jwk x coordinate is absent"))?;
    let y_str = jwk
        .get("y")
        .and_then(Value::as_str)
        .ok_or_else(|| OAuthAsError::invalid_dpop_proof(op, "DPoP jwk y coordinate is absent"))?;
    let x_bytes = neco_base64::decode_url_strict(x_str).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP jwk x coordinate decoding failed")
            .with_source(err)
    })?;
    let y_bytes = neco_base64::decode_url_strict(y_str).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP jwk y coordinate decoding failed")
            .with_source(err)
    })?;
    if x_bytes.len() != 32 || y_bytes.len() != 32 {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk x and y coordinates must each be 32 bytes",
        ));
    }

    let mut x_arr = [0u8; 32];
    let mut y_arr = [0u8; 32];
    x_arr.copy_from_slice(&x_bytes);
    y_arr.copy_from_slice(&y_bytes);
    if !is_valid_p256_affine_point(&x_arr, &y_arr) {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk is not a valid P-256 curve point",
        ));
    }
    let mut sec1_compressed = [0u8; 33];
    sec1_compressed[0] = if (y_arr[31] & 1) == 1 { 0x03 } else { 0x02 };
    sec1_compressed[1..33].copy_from_slice(&x_arr);
    let public_key = ParsedDidKey::new(KeyAlgorithm::P256, &sec1_compressed).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP jwk is not a valid P-256 curve point")
            .with_source(err)
    })?;

    let signature = EcdsaSignature::from_bytes(&signature_bytes).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "ES256 signature must be 64 bytes").with_source(err)
    })?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "SHA-256 digest failed").with_source(err)
    })?;
    public_key
        .verify_prehash(&digest, &signature, SRule::NormalizeHighS)
        .map_err(|err| match err {
            DidKeyVerifyFailure::CurveBackend { .. } => OAuthAsError::new(
                500,
                "server_error",
                op,
                "DPoP ES256 signature verification backend failed",
            )
            .with_source(err),
            DidKeyVerifyFailure::SignatureMismatch { .. }
            | DidKeyVerifyFailure::HighSRejected { .. }
            | DidKeyVerifyFailure::ScalarOutOfRange { .. } => {
                OAuthAsError::invalid_dpop_proof(op, "DPoP ES256 signature verification failed")
                    .with_source(err)
            }
        })?;

    let htm = claims
        .get("htm")
        .and_then(Value::as_str)
        .ok_or_else(|| OAuthAsError::invalid_dpop_proof(op, "DPoP claim htm is absent"))?;
    if htm != request.expected_method {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htm does not match HTTP method",
        ));
    }

    let htu_raw = claims
        .get("htu")
        .and_then(Value::as_str)
        .ok_or_else(|| OAuthAsError::invalid_dpop_proof(op, "DPoP claim htu is absent"))?;
    let parsed_htu = Url::parse(htu_raw).map_err(|err| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP claim htu is not a valid URL").with_source(err)
    })?;
    if parsed_htu.query().is_some() || parsed_htu.fragment().is_some() {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htu must not contain query or fragment",
        ));
    }
    let expected_htu = strip_url_query_and_fragment(request.expected_url)
        .ok_or_else(|| OAuthAsError::new(500, "server_error", op, "expected htu URL is invalid"))?;
    if parsed_htu.as_str() != expected_htu {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htu does not match request target",
        ));
    }

    let iat = claims.get("iat").and_then(Value::as_u64).ok_or_else(|| {
        OAuthAsError::invalid_dpop_proof(op, "DPoP claim iat must be an unsigned Unix timestamp")
    })?;
    if request.now.abs_diff(iat) > DPOP_IAT_SKEW_SECS {
        return Err(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim iat is outside allowed clock skew window",
        ));
    }

    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or_else(|| {
            OAuthAsError::invalid_dpop_proof(op, "DPoP claim jti must be a non-empty string")
        })?;

    let ath = claims.get("ath").and_then(Value::as_str).map(str::to_owned);
    if let Some(access_token) = request.expected_access_token {
        let expected_ath = sha256_base64url(op, access_token.as_bytes())?;
        let Some(actual_ath) = ath.as_deref() else {
            return Err(OAuthAsError::invalid_dpop_proof(
                op,
                "DPoP claim ath is required when access token is presented",
            ));
        };
        if !constant_time_eq(actual_ath.as_bytes(), expected_ath.as_bytes()) {
            return Err(OAuthAsError::invalid_dpop_proof(
                op,
                "DPoP claim ath does not match access token hash",
            ));
        }
    }

    let nonce_claim = claims
        .get("nonce")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let verified_nonce = nonce_claim.clone().unwrap_or_default();

    let canonical_jwk = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        neco_base64::encode_url(&x_bytes),
        neco_base64::encode_url(&y_bytes),
    );
    let jkt = sha256_base64url(op, canonical_jwk.as_bytes())?;
    let jti_key = sha256_base64url(op, format!("{jkt}\0{jti}").as_bytes())?;

    Ok(ParsedDpopProof {
        verified: VerifiedDpopProof {
            jkt,
            jti: jti.to_owned(),
            iat,
            nonce: verified_nonce,
            ath,
        },
        nonce_claim,
        jti_key,
    })
}

pub fn verify_dpop_proof(
    store: &PdsStoreAdapter,
    request: &DpopVerificationRequest<'_>,
) -> Result<(VerifiedDpopProof, String), OAuthAsError> {
    let op = "verify_dpop_proof";
    let parsed = match parse_and_verify_dpop_proof_crypto(op, request) {
        Ok(parsed) => parsed,
        Err(err) => {
            let fresh_nonce = issue_dpop_nonce(store, request.namespace, request.now)?;
            return Err(adjust_dpop_error_for_namespace(
                request.namespace,
                err,
                fresh_nonce,
            ));
        }
    };

    let fresh_nonce = random_base64url_token(op)?;
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::DpopJti(parsed.jti_key.clone())),
            |view| {
                decide_verify_dpop_proof(
                    view,
                    &parsed,
                    request.namespace,
                    &fresh_nonce,
                    request.now,
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, Some(fresh_nonce.clone())))?;

    match outcome {
        Outcome::Admit(verified) => Ok((verified, fresh_nonce)),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[allow(clippy::too_many_arguments)]
    fn build_signed_dpop(
        secret: &neco_p256::SecretKey,
        htm: &str,
        htu: &str,
        iat: u64,
        jti: &str,
        nonce: Option<&str>,
        ath: Option<&str>,
        force_high_s: bool,
    ) -> String {
        let public = secret.public_key().unwrap();
        let (x, y) = decompress_p256_sec1(&public.to_sec1_bytes());
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": neco_base64::encode_url(&x),
                "y": neco_base64::encode_url(&y),
            }
        });
        let mut claims = json!({
            "htm": htm,
            "htu": htu,
            "iat": iat,
            "jti": jti,
        });
        if let Some(n) = nonce {
            claims["nonce"] = json!(n);
        }
        if let Some(a) = ath {
            claims["ath"] = json!(a);
        }
        let header_b64 = neco_base64::encode_url(&serde_json::to_vec(&header).unwrap());
        let claims_b64 = neco_base64::encode_url(&serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{header_b64}.{claims_b64}");
        let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).unwrap();
        let mut sig = secret.sign_ecdsa_prehash(digest).unwrap().to_bytes();
        if force_high_s {
            sig = neco_atproto_identity::test_support::into_high_s(
                &sig,
                &neco_atproto_identity::test_support::P256_ORDER,
            );
        }
        format!("{signing_input}.{}", neco_base64::encode_url(&sig))
    }

    #[test]
    fn high_s_es256_dpop_proof_is_normalized_and_accepted() {
        let store = PdsStoreAdapter::new().unwrap();
        let now = 1_700_000_000;
        let nonce = issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();
        let secret = neco_p256::SecretKey::generate().unwrap();
        let proof = build_signed_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-high-s-1",
            Some(&nonce),
            None,
            true,
        );
        let (verified, next_nonce) = verify_dpop_proof(
            &store,
            &DpopVerificationRequest {
                proof_jwt: &proof,
                expected_method: "POST",
                expected_url: "http://127.0.0.1:2583/oauth/par",
                namespace: DpopNonceNamespace::AuthorizationServer,
                expected_access_token: None,
                now,
            },
        )
        .unwrap();
        assert_eq!(verified.jti, "jti-high-s-1");
        assert!(!next_nonce.is_empty());
    }

    #[test]
    fn dpop_rejects_jti_replay_and_invalid_claims() {
        let store = PdsStoreAdapter::new().unwrap();
        let now = 1_700_000_000;
        let nonce = issue_dpop_nonce(&store, DpopNonceNamespace::ResourceServer, now).unwrap();
        let secret = neco_p256::SecretKey::generate().unwrap();
        let token = "access-token-sample";
        let ath = sha256_base64url("test", token.as_bytes()).unwrap();
        let proof = build_signed_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/xrpc/com.atproto.repo.createRecord",
            now,
            "jti-replay-1",
            Some(&nonce),
            Some(&ath),
            false,
        );
        let req = DpopVerificationRequest {
            proof_jwt: &proof,
            expected_method: "POST",
            expected_url: "http://127.0.0.1:2583/xrpc/com.atproto.repo.createRecord?foo=bar",
            namespace: DpopNonceNamespace::ResourceServer,
            expected_access_token: Some(token),
            now,
        };
        assert!(verify_dpop_proof(&store, &req).is_ok());

        let replay_err = verify_dpop_proof(&store, &req).unwrap_err();
        assert_eq!(replay_err.status, 401);
        assert_eq!(replay_err.code, "invalid_dpop_proof");
        assert!(replay_err.dpop_nonce.is_some());

        let stale_proof = build_signed_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/xrpc/com.atproto.repo.createRecord",
            now - 1000,
            "jti-stale",
            Some(&nonce),
            Some(&ath),
            false,
        );
        let stale_err = verify_dpop_proof(
            &store,
            &DpopVerificationRequest {
                proof_jwt: &stale_proof,
                ..req
            },
        )
        .unwrap_err();
        assert_eq!(stale_err.code, "invalid_dpop_proof");
    }

    #[test]
    fn missing_nonce_returns_use_dpop_nonce_with_fresh_nonce() {
        let store = PdsStoreAdapter::new().unwrap();
        let now = 1_700_000_000;
        let secret = neco_p256::SecretKey::generate().unwrap();
        let proof = build_signed_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-no-nonce",
            None,
            None,
            false,
        );
        let err = verify_dpop_proof(
            &store,
            &DpopVerificationRequest {
                proof_jwt: &proof,
                expected_method: "POST",
                expected_url: "http://127.0.0.1:2583/oauth/par",
                namespace: DpopNonceNamespace::AuthorizationServer,
                expected_access_token: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.code, "use_dpop_nonce");
        assert!(err.dpop_nonce.is_some());
    }

    #[test]
    fn expired_jti_entry_can_be_overwritten_after_ttl() {
        let store = PdsStoreAdapter::new().unwrap();
        let now = 1_700_000_000;
        let nonce1 =
            issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();
        let secret = neco_p256::SecretKey::generate().unwrap();
        let proof1 = build_signed_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-expiring",
            Some(&nonce1),
            None,
            false,
        );
        verify_dpop_proof(
            &store,
            &DpopVerificationRequest {
                proof_jwt: &proof1,
                expected_method: "POST",
                expected_url: "http://127.0.0.1:2583/oauth/par",
                namespace: DpopNonceNamespace::AuthorizationServer,
                expected_access_token: None,
                now,
            },
        )
        .unwrap();

        let later = now + DPOP_JTI_TTL_SECS + 1;
        let nonce2 =
            issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, later).unwrap();
        let proof2 = build_signed_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            later,
            "jti-expiring",
            Some(&nonce2),
            None,
            false,
        );
        let (verified, _) = verify_dpop_proof(
            &store,
            &DpopVerificationRequest {
                proof_jwt: &proof2,
                expected_method: "POST",
                expected_url: "http://127.0.0.1:2583/oauth/par",
                namespace: DpopNonceNamespace::AuthorizationServer,
                expected_access_token: None,
                now: later,
            },
        )
        .unwrap();
        assert_eq!(verified.jti, "jti-expiring");
    }
}
