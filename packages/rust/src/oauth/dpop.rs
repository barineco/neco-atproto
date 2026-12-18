use super::{runtime::Runtime, values::PrivateKey, *};
use ring::signature::KeyPair;
use serde_json::json;
use url::Url;
pub(super) fn hash(bytes: &[u8]) -> Result<String, OAuthFailure> {
    let digest = neco_sha2::Sha256::digest(bytes).map_err(|cause| {
        let mut failure = OAuthFailure::new(
            OAuthOperation::Decode,
            OAuthStage::Crypto,
            OAuthFailureKind::Crypto,
        );
        failure.cause.hash = Some(cause);
        failure
    })?;
    Ok(neco_base64::encode_url(&digest))
}
pub(super) fn proof(
    runtime: &mut Runtime,
    key: &PrivateKey,
    method: &str,
    target: &Url,
    nonce: Option<&str>,
    access: Option<&str>,
) -> Result<String, OAuthFailure> {
    let signer = Runtime::restore_key(key.bytes())?;
    let point = signer.public_key().as_ref();
    if point.len() != 65 || point.first() != Some(&4) {
        return Err(OAuthFailure::new(
            OAuthOperation::Decode,
            OAuthStage::Crypto,
            OAuthFailureKind::Crypto,
        ));
    }
    let (Some(x), Some(y)) = (point.get(1..33), point.get(33..65)) else {
        return Err(OAuthFailure::new(
            OAuthOperation::Decode,
            OAuthStage::Crypto,
            OAuthFailureKind::Crypto,
        ));
    };
    let header = json!({"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":neco_base64::encode_url(x),"y":neco_base64::encode_url(y)}});
    let mut htu = target.clone();
    htu.set_query(None);
    htu.set_fragment(None);
    let mut claims = json!({"htm":method,"htu":htu.as_str(),"iat":runtime.utc()?,"jti":neco_base64::encode_url(&runtime.random(24)?)});
    if let Some(obj) = claims.as_object_mut() {
        if let Some(n) = nonce {
            obj.insert("nonce".into(), json!(n));
        }
        if let Some(a) = access {
            obj.insert("ath".into(), json!(hash(a.as_bytes())?));
        }
    }
    let encode = |v: serde_json::Value| {
        serde_json::to_vec(&v)
            .map(|b| neco_base64::encode_url(&b))
            .map_err(|cause| {
                let mut failure = OAuthFailure::new(
                    OAuthOperation::Decode,
                    OAuthStage::Crypto,
                    OAuthFailureKind::Crypto,
                );
                failure.cause.field = Some("dpop");
                failure.cause.source = Some(std::sync::Arc::new(cause));
                failure
            })
    };
    let message = format!("{}.{}", encode(header)?, encode(claims)?);
    let signature = runtime.sign(&signer, message.as_bytes())?;
    Ok(format!(
        "{}.{}",
        message,
        neco_base64::encode_url(signature.as_bytes())
    ))
}
