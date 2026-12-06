use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::oauth::{constant_time_eq, random_base64url_token, sha256_base64url, OAuthAsError};
use crate::storage_ports::{PdsMetadataStore, TABLE_OAUTH_DPOP_JTIS, TABLE_OAUTH_DPOP_NONCES};

const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

const ZERO_SCALAR: [u8; 32] = [0u8; 32];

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
    for (index, chunk) in bytes.as_chunks::<8>().0.iter().rev().enumerate() {
        limbs[index] = u64::from_be_bytes(*chunk);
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
    for index in (0..4).rev() {
        match a[index].cmp(&b[index]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn fp_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for index in 0..4 {
        let sum = u128::from(a[index]) + u128::from(b[index]) + carry;
        out[index] = sum as u64;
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
    for index in 0..4 {
        let ai = u128::from(a[index]);
        let bi = u128::from(b[index]) + borrow;
        if ai >= bi {
            out[index] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[index] = ((1u128 << 64) + ai - bi) as u64;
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
    for limb_index in (0..4).rev() {
        for bit in (0..64).rev() {
            acc = fp_add(acc, acc);
            if ((b[limb_index] >> bit) & 1) == 1 {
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
    fn prefix(self) -> &'static str {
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

#[derive(Serialize, Deserialize)]
struct StoredNonce {
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredJti {
    expires_at: u64,
}

pub fn normalize_p256_signature(
    operation: &'static str,
    raw: &[u8],
) -> Result<[u8; 64], OAuthAsError> {
    if raw.len() != 64 {
        return Err(OAuthAsError::invalid_dpop_proof(
            operation,
            "ES256 signature must be 64 bytes",
        ));
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&raw[..32]);
    s.copy_from_slice(&raw[32..]);

    if r == ZERO_SCALAR || r >= P256_ORDER {
        return Err(OAuthAsError::invalid_dpop_proof(
            operation,
            "ES256 signature scalar r is outside [1, n - 1]",
        ));
    }
    if s == ZERO_SCALAR || s >= P256_ORDER {
        return Err(OAuthAsError::invalid_dpop_proof(
            operation,
            "ES256 signature scalar s is outside [1, n - 1]",
        ));
    }

    let s_low = if s > P256_HALF_ORDER {
        sub_be_256(&P256_ORDER, &s)
    } else {
        s
    };

    let mut normalized = [0u8; 64];
    normalized[..32].copy_from_slice(&r);
    normalized[32..].copy_from_slice(&s_low);
    Ok(normalized)
}

fn sub_be_256(lhs: &[u8; 32], rhs: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for index in (0..32).rev() {
        let a = u16::from(lhs[index]);
        let b = u16::from(rhs[index]) + borrow;
        if a >= b {
            out[index] = (a - b) as u8;
            borrow = 0;
        } else {
            out[index] = (a + 256 - b) as u8;
            borrow = 1;
        }
    }
    out
}

pub fn issue_dpop_nonce(
    store: &dyn PdsMetadataStore,
    namespace: DpopNonceNamespace,
    now: u64,
) -> Result<String, OAuthAsError> {
    let nonce = random_base64url_token("issue_dpop_nonce")?;
    let record = StoredNonce {
        expires_at: now.saturating_add(DPOP_NONCE_TTL_SECS),
    };
    let encoded = serde_json::to_vec(&record).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            "issue_dpop_nonce",
            "failed to encode DPoP nonce",
        )
        .with_source(err)
    })?;
    let key = format!("{}:{nonce}", namespace.prefix());
    store
        .put_kv(TABLE_OAUTH_DPOP_NONCES, &key, &encoded)
        .map_err(|err| OAuthAsError::storage("issue_dpop_nonce", err))?;
    Ok(nonce)
}

fn validate_stored_nonce(
    store: &dyn PdsMetadataStore,
    namespace: DpopNonceNamespace,
    nonce: &str,
    now: u64,
) -> Result<bool, OAuthAsError> {
    if nonce.is_empty() {
        return Ok(false);
    }
    let key = format!("{}:{nonce}", namespace.prefix());
    let Some(bytes) = store
        .get_kv(TABLE_OAUTH_DPOP_NONCES, &key)
        .map_err(|err| OAuthAsError::storage("verify_dpop_nonce", err))?
    else {
        return Ok(false);
    };
    let stored: StoredNonce = serde_json::from_slice(&bytes).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            "verify_dpop_nonce",
            "failed to decode stored DPoP nonce",
        )
        .with_source(err)
    })?;
    Ok(now < stored.expires_at)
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

pub fn verify_dpop_proof(
    store: &dyn PdsMetadataStore,
    request: &DpopVerificationRequest<'_>,
) -> Result<(VerifiedDpopProof, String), OAuthAsError> {
    let op = "verify_dpop_proof";
    let fresh_nonce = issue_dpop_nonce(store, request.namespace, request.now)?;
    let attach_nonce = |err: OAuthAsError| {
        let err = match request.namespace {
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
        err.with_dpop_nonce(fresh_nonce.clone())
    };

    let parts: Vec<&str> = request.proof_jwt.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP proof must be a compact 3-part JWS",
        )));
    }

    let header_bytes = neco_base64::decode_url_strict(parts[0]).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP header base64url decoding failed")
                .with_source(err),
        )
    })?;
    let claims_bytes = neco_base64::decode_url_strict(parts[1]).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP claims base64url decoding failed")
                .with_source(err),
        )
    })?;
    let signature_bytes = neco_base64::decode_url_strict(parts[2]).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP signature base64url decoding failed")
                .with_source(err),
        )
    })?;

    let header: Value = serde_json::from_slice(&header_bytes).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP header JSON decoding failed")
                .with_source(err),
        )
    })?;
    let claims: Value = serde_json::from_slice(&claims_bytes).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP claims JSON decoding failed")
                .with_source(err),
        )
    })?;

    if header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP header typ must be dpop+jwt",
        )));
    }
    if header.get("alg").and_then(Value::as_str) != Some("ES256") {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP header alg must be ES256",
        )));
    }
    let jwk = header
        .get("jwk")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            attach_nonce(OAuthAsError::invalid_dpop_proof(
                op,
                "DPoP header jwk must be a JSON object",
            ))
        })?;
    if jwk.contains_key("d") {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk must not contain private key parameter d",
        )));
    }
    if jwk.get("kty").and_then(Value::as_str) != Some("EC")
        || jwk.get("crv").and_then(Value::as_str) != Some("P-256")
    {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk must be an EC P-256 public key",
        )));
    }
    let x_str = jwk.get("x").and_then(Value::as_str).ok_or_else(|| {
        attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk x coordinate is absent",
        ))
    })?;
    let y_str = jwk.get("y").and_then(Value::as_str).ok_or_else(|| {
        attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk y coordinate is absent",
        ))
    })?;
    let x_bytes = neco_base64::decode_url_strict(x_str).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP jwk x coordinate decoding failed")
                .with_source(err),
        )
    })?;
    let y_bytes = neco_base64::decode_url_strict(y_str).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP jwk y coordinate decoding failed")
                .with_source(err),
        )
    })?;
    if x_bytes.len() != 32 || y_bytes.len() != 32 {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk x and y coordinates must each be 32 bytes",
        )));
    }

    let mut x_arr = [0u8; 32];
    let mut y_arr = [0u8; 32];
    x_arr.copy_from_slice(&x_bytes);
    y_arr.copy_from_slice(&y_bytes);
    if !is_valid_p256_affine_point(&x_arr, &y_arr) {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP jwk is not a valid P-256 curve point",
        )));
    }
    let mut sec1_compressed = [0u8; 33];
    sec1_compressed[0] = if (y_arr[31] & 1) == 1 { 0x03 } else { 0x02 };
    sec1_compressed[1..33].copy_from_slice(&x_arr);
    let public_key = neco_p256::PublicKey::from_sec1_bytes(&sec1_compressed).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP jwk is not a valid P-256 curve point")
                .with_source(err),
        )
    })?;

    let normalized_sig = normalize_p256_signature(op, &signature_bytes).map_err(&attach_nonce)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).map_err(|err| {
        attach_nonce(
            OAuthAsError::new(500, "server_error", op, "SHA-256 digest failed").with_source(err),
        )
    })?;
    public_key
        .verify_ecdsa_prehash(
            digest,
            &neco_p256::EcdsaSignature::from_bytes(normalized_sig),
        )
        .map_err(|err| {
            attach_nonce(
                OAuthAsError::invalid_dpop_proof(op, "DPoP ES256 signature verification failed")
                    .with_source(err),
            )
        })?;

    let htm = claims.get("htm").and_then(Value::as_str).ok_or_else(|| {
        attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htm is absent",
        ))
    })?;
    if htm != request.expected_method {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htm does not match HTTP method",
        )));
    }

    let htu_raw = claims.get("htu").and_then(Value::as_str).ok_or_else(|| {
        attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htu is absent",
        ))
    })?;
    let parsed_htu = Url::parse(htu_raw).map_err(|err| {
        attach_nonce(
            OAuthAsError::invalid_dpop_proof(op, "DPoP claim htu is not a valid URL")
                .with_source(err),
        )
    })?;
    if parsed_htu.query().is_some() || parsed_htu.fragment().is_some() {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htu must not contain query or fragment",
        )));
    }
    let expected_htu = strip_url_query_and_fragment(request.expected_url).ok_or_else(|| {
        attach_nonce(OAuthAsError::new(
            500,
            "server_error",
            op,
            "expected htu URL is invalid",
        ))
    })?;
    if parsed_htu.as_str() != expected_htu {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim htu does not match request target",
        )));
    }

    let iat = claims.get("iat").and_then(Value::as_u64).ok_or_else(|| {
        attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim iat must be an unsigned Unix timestamp",
        ))
    })?;
    if request.now.abs_diff(iat) > DPOP_IAT_SKEW_SECS {
        return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
            op,
            "DPoP claim iat is outside allowed clock skew window",
        )));
    }

    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or_else(|| {
            attach_nonce(OAuthAsError::invalid_dpop_proof(
                op,
                "DPoP claim jti must be a non-empty string",
            ))
        })?;

    let ath = claims.get("ath").and_then(Value::as_str).map(str::to_owned);
    if let Some(access_token) = request.expected_access_token {
        let expected_ath = sha256_base64url(op, access_token.as_bytes()).map_err(&attach_nonce)?;
        let Some(actual_ath) = ath.as_deref() else {
            return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
                op,
                "DPoP claim ath is required when access token is presented",
            )));
        };
        if !constant_time_eq(actual_ath.as_bytes(), expected_ath.as_bytes()) {
            return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
                op,
                "DPoP claim ath does not match access token hash",
            )));
        }
    }

    let nonce_claim = claims.get("nonce").and_then(Value::as_str);
    let nonce_valid = match nonce_claim {
        Some(value) => validate_stored_nonce(store, request.namespace, value, request.now)
            .map_err(&attach_nonce)?,
        None => false,
    };
    if !nonce_valid {
        return Err(match request.namespace {
            DpopNonceNamespace::AuthorizationServer => {
                OAuthAsError::use_dpop_nonce_as(op, fresh_nonce)
            }
            DpopNonceNamespace::ResourceServer => {
                OAuthAsError::use_dpop_nonce_resource(op, fresh_nonce)
            }
        });
    }
    let verified_nonce = nonce_claim.unwrap_or_default().to_owned();

    let canonical_jwk = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        neco_base64::encode_url(&x_bytes),
        neco_base64::encode_url(&y_bytes),
    );
    let jkt = sha256_base64url(op, canonical_jwk.as_bytes()).map_err(&attach_nonce)?;

    let jti_key =
        sha256_base64url(op, format!("{jkt}\0{jti}").as_bytes()).map_err(&attach_nonce)?;
    if let Some(existing_bytes) = store
        .get_kv(TABLE_OAUTH_DPOP_JTIS, &jti_key)
        .map_err(|err| attach_nonce(OAuthAsError::storage(op, err)))?
    {
        let stored_existing: StoredJti =
            serde_json::from_slice(&existing_bytes).map_err(|err| {
                attach_nonce(
                    OAuthAsError::new(500, "server_error", op, "failed to decode stored DPoP jti")
                        .with_source(err),
                )
            })?;
        if request.now < stored_existing.expires_at {
            return Err(attach_nonce(OAuthAsError::invalid_dpop_proof(
                op,
                "DPoP proof jti has already been used",
            )));
        }
    }
    let stored_jti = StoredJti {
        expires_at: request.now.saturating_add(DPOP_JTI_TTL_SECS),
    };
    let encoded_jti = serde_json::to_vec(&stored_jti).map_err(|err| {
        attach_nonce(
            OAuthAsError::new(500, "server_error", op, "failed to encode DPoP jti")
                .with_source(err),
        )
    })?;
    store
        .put_kv(TABLE_OAUTH_DPOP_JTIS, &jti_key, &encoded_jti)
        .map_err(|err| attach_nonce(OAuthAsError::storage(op, err)))?;

    Ok((
        VerifiedDpopProof {
            jkt,
            jti: jti.to_owned(),
            iat,
            nonce: verified_nonce,
            ath,
        },
        fresh_nonce,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_ports::MemoryMetadataStore;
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
            let mut s = [0u8; 32];
            s.copy_from_slice(&sig[32..]);
            let high_s = sub_be_256(&P256_ORDER, &s);
            assert!(high_s > P256_HALF_ORDER);
            sig[32..].copy_from_slice(&high_s);
        }
        format!("{signing_input}.{}", neco_base64::encode_url(&sig))
    }

    #[test]
    fn high_s_es256_dpop_proof_is_normalized_and_accepted() {
        let store = MemoryMetadataStore::new();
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
    fn normalize_rejects_zero_and_out_of_range_scalars() {
        let mut sig = [0u8; 64];
        assert!(normalize_p256_signature("test", &sig).is_err());
        sig[31] = 1;
        sig[32..].copy_from_slice(&P256_ORDER);
        assert!(normalize_p256_signature("test", &sig).is_err());
    }

    #[test]
    fn dpop_rejects_jti_replay_and_invalid_claims() {
        let store = MemoryMetadataStore::new();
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
        let store = MemoryMetadataStore::new();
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
        let store = MemoryMetadataStore::new();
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
