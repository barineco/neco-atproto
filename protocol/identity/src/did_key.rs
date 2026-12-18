use crate::ecdsa_signature::EcdsaSignature;
use crate::encoding::{base58btc_decode, base58btc_encode};
use crate::failure::{IdentityFailure, IdentityFailureKind, Witness};
use std::fmt;

pub(crate) const SECP256K1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

pub(crate) const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

const ZERO_SCALAR: [u8; 32] = [0u8; 32];

pub(crate) fn subtract_be_32(order: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for ((dst, &lhs), &rhs) in out
        .iter_mut()
        .rev()
        .zip(order.iter().rev())
        .zip(value.iter().rev())
    {
        let lhs = u16::from(lhs);
        let rhs = u16::from(rhs) + borrow;
        if lhs >= rhs {
            *dst = (lhs - rhs) as u8;
            borrow = 0;
        } else {
            *dst = (lhs + 256 - rhs) as u8;
            borrow = 1;
        }
    }
    out
}

fn split_signature(sig: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    let (left, right) = sig.split_at(32);
    r.copy_from_slice(left);
    s.copy_from_slice(right);
    (r, s)
}

fn join_signature(r: [u8; 32], s: [u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let (left, right) = out.split_at_mut(32);
    left.copy_from_slice(&r);
    right.copy_from_slice(&s);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Secp256k1,
    P256,
}

impl KeyAlgorithm {
    fn multicodec_prefix(self) -> [u8; 2] {
        match self {
            Self::Secp256k1 => [0xe7, 0x01],
            Self::P256 => [0x80, 0x24],
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Secp256k1 => "secp256k1",
            Self::P256 => "P-256",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SRule {
    LowSRequired,
    NormalizeHighS,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scalar {
    R,
    S,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurveFailure {
    Secp(neco_secp::SecpError),
    P256(neco_p256::P256Error),
}

impl fmt::Display for CurveFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secp(err) => write!(f, "secp256k1 backend error: {err}"),
            Self::P256(err) => write!(f, "P-256 backend error: {err}"),
        }
    }
}

impl std::error::Error for CurveFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Secp(err) => Some(err),
            Self::P256(err) => Some(err),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DidKeyVerifyFailure {
    SignatureMismatch {
        algorithm: KeyAlgorithm,
    },
    HighSRejected {
        algorithm: KeyAlgorithm,
    },
    ScalarOutOfRange {
        component: Scalar,
    },
    CurveBackend {
        algorithm: KeyAlgorithm,
        source: CurveFailure,
    },
}

impl fmt::Display for DidKeyVerifyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignatureMismatch { algorithm } => {
                write!(f, "{} ECDSA signature mismatch", algorithm.label())
            }
            Self::HighSRejected { algorithm } => {
                write!(
                    f,
                    "{} ECDSA signature requires low-S scalar",
                    algorithm.label()
                )
            }
            Self::ScalarOutOfRange { component } => {
                let name = match component {
                    Scalar::R => "r",
                    Scalar::S => "s",
                };
                write!(f, "ECDSA signature scalar {name} is out of range")
            }
            Self::CurveBackend { algorithm, source } => {
                write!(
                    f,
                    "{} ECDSA verification backend failed: {source}",
                    algorithm.label()
                )
            }
        }
    }
}

impl std::error::Error for DidKeyVerifyFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CurveBackend { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedPublicKey {
    Secp256k1(neco_secp::PublicKey),
    P256(neco_p256::PublicKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDidKey {
    algorithm: KeyAlgorithm,
    compressed_public_key: [u8; 33],
    public_key: ParsedPublicKey,
}

impl ParsedDidKey {
    pub fn new(algorithm: KeyAlgorithm, key: &[u8; 33]) -> Result<Self, IdentityFailure> {
        let fail = |condition| {
            IdentityFailure::new(
                IdentityFailureKind::InvalidSyntax,
                "construct_public_key",
                "supplied key",
                "curve point",
                condition,
            )
            .with_raw(key.to_vec())
        };
        let [first, ..] = *key;
        if !matches!(first, 2 | 3) {
            return Err(fail("compressed SEC1 prefix required"));
        }
        let public_key = match algorithm {
            KeyAlgorithm::Secp256k1 => ParsedPublicKey::Secp256k1(
                neco_secp::PublicKey::from_sec1_bytes(key)
                    .map_err(|e| fail("invalid secp256k1 point").with_source(e))?,
            ),
            KeyAlgorithm::P256 => ParsedPublicKey::P256(
                neco_p256::PublicKey::from_sec1_bytes(key)
                    .map_err(|e| fail("invalid P-256 point").with_source(e))?,
            ),
        };
        Ok(Self {
            algorithm,
            compressed_public_key: *key,
            public_key,
        })
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub fn compressed_public_key(&self) -> &[u8; 33] {
        &self.compressed_public_key
    }

    pub fn verify_prehash(
        &self,
        prehash: &[u8; 32],
        signature: &EcdsaSignature,
        rule: SRule,
    ) -> Result<(), DidKeyVerifyFailure> {
        let (r, s) = split_signature(signature.as_bytes());
        let (order, half_order) = match self.algorithm {
            KeyAlgorithm::Secp256k1 => (&SECP256K1_ORDER, &SECP256K1_HALF_ORDER),
            KeyAlgorithm::P256 => (&P256_ORDER, &P256_HALF_ORDER),
        };
        if r == ZERO_SCALAR || r >= *order {
            return Err(DidKeyVerifyFailure::ScalarOutOfRange {
                component: Scalar::R,
            });
        }
        if s == ZERO_SCALAR || s >= *order {
            return Err(DidKeyVerifyFailure::ScalarOutOfRange {
                component: Scalar::S,
            });
        }
        let s = if s > *half_order {
            match rule {
                SRule::LowSRequired => {
                    return Err(DidKeyVerifyFailure::HighSRejected {
                        algorithm: self.algorithm,
                    });
                }
                SRule::NormalizeHighS => subtract_be_32(order, &s),
            }
        } else {
            s
        };
        let raw_sig = join_signature(r, s);
        match &self.public_key {
            ParsedPublicKey::Secp256k1(public) => public
                .verify_ecdsa_prehash(*prehash, &neco_secp::EcdsaSignature::from_bytes(raw_sig))
                .map_err(|err| match err {
                    neco_secp::SecpError::InvalidSignature => {
                        DidKeyVerifyFailure::SignatureMismatch {
                            algorithm: KeyAlgorithm::Secp256k1,
                        }
                    }
                    other => DidKeyVerifyFailure::CurveBackend {
                        algorithm: KeyAlgorithm::Secp256k1,
                        source: CurveFailure::Secp(other),
                    },
                }),
            ParsedPublicKey::P256(public) => public
                .verify_ecdsa_prehash(*prehash, &neco_p256::EcdsaSignature::from_bytes(raw_sig))
                .map_err(|err| match err {
                    neco_p256::P256Error::InvalidSignature => {
                        DidKeyVerifyFailure::SignatureMismatch {
                            algorithm: KeyAlgorithm::P256,
                        }
                    }
                    other => DidKeyVerifyFailure::CurveBackend {
                        algorithm: KeyAlgorithm::P256,
                        source: CurveFailure::P256(other),
                    },
                }),
        }
    }
}

pub fn encode_did_key(key: &ParsedDidKey) -> String {
    let mut bytes = key.algorithm.multicodec_prefix().to_vec();
    bytes.extend_from_slice(&key.compressed_public_key);
    format!("did:key:z{}", base58btc_encode(&bytes))
}

pub fn parse_did_key(input: &str) -> Result<ParsedDidKey, IdentityFailure> {
    let fail = |condition| {
        IdentityFailure::new(
            IdentityFailureKind::InvalidSyntax,
            "decode_did_key",
            "supplied did:key",
            "publicKeyMultibase",
            condition,
        )
        .with_witness(Witness::RejectedInput(input.to_owned()))
    };
    let encoded = input
        .strip_prefix("did:key:z")
        .ok_or_else(|| fail("base58btc did:key prefix required"))?;
    let decoded = base58btc_decode(encoded).map_err(|e| {
        fail("invalid base58btc").with_cause(
            IdentityFailure::new(
                IdentityFailureKind::InvalidSyntax,
                "decode_base58btc",
                "supplied did:key",
                "multibase",
                "invalid base58btc encoding",
            )
            .with_source(e),
        )
    })?;
    let algorithm = if decoded.starts_with(&[0xe7, 0x01]) {
        KeyAlgorithm::Secp256k1
    } else if decoded.starts_with(&[0x80, 0x24]) {
        KeyAlgorithm::P256
    } else {
        return Err(fail("unsupported key multicodec"));
    };
    let Some(tail) = decoded.get(2..) else {
        return Err(fail("compressed key must be 33 bytes"));
    };
    let Ok(bytes): Result<[u8; 33], _> = tail.try_into() else {
        return Err(fail("compressed key must be 33 bytes"));
    };
    let key = ParsedDidKey::new(algorithm, &bytes)
        .map_err(|cause| fail("invalid curve point").with_cause(cause))?;
    if encode_did_key(&key) != input {
        return Err(fail("noncanonical key encoding"));
    }
    Ok(key)
}

pub fn secp256k1_xonly_from_did_key(input: &str) -> Result<[u8; 32], IdentityFailure> {
    let key = parse_did_key(input)?;
    if key.algorithm != KeyAlgorithm::Secp256k1 {
        return Err(IdentityFailure::new(
            IdentityFailureKind::UnsupportedMethod,
            "decode_xonly_key",
            "supplied did:key",
            "algorithm",
            "secp256k1 required",
        )
        .with_witness(Witness::RejectedInput(input.to_owned())));
    }
    let [_, x @ ..] = key.compressed_public_key;
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc7515_a3_key_and_sig() -> (ParsedDidKey, [u8; 32], EcdsaSignature) {
        let x = neco_base64::decode_url_strict("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
            .expect("x");
        let y = neco_base64::decode_url_strict("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
            .expect("y");
        let mut sec1 = [0u8; 33];
        sec1[0] = if (y[31] & 1) == 1 { 0x03 } else { 0x02 };
        sec1[1..33].copy_from_slice(&x);
        let key = ParsedDidKey::new(KeyAlgorithm::P256, &sec1).expect("RFC 7515 A.3 key");
        let signing_input = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).expect("sha256");
        let raw_sig = neco_base64::decode_url_strict(
            "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
        )
        .expect("sig");
        let sig = EcdsaSignature::from_bytes(&raw_sig).expect("64 bytes");
        (key, digest, sig)
    }

    #[test]
    fn validated_keys_roundtrip_and_reject_invalid_points() {
        for input in [
            "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme",
            "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169",
        ] {
            let key = parse_did_key(input).unwrap();
            assert_eq!(encode_did_key(&key), input);
            assert_eq!(
                ParsedDidKey::new(key.algorithm(), key.compressed_public_key()).unwrap(),
                key
            );
        }
        for algorithm in [KeyAlgorithm::Secp256k1, KeyAlgorithm::P256] {
            assert!(ParsedDidKey::new(algorithm, &[0; 33]).is_err());
            let mut invalid = [255; 33];
            invalid[0] = 2;
            assert!(ParsedDidKey::new(algorithm, &invalid).is_err());
        }
        assert!(parse_did_key("did:key:f123").is_err());
        assert!(parse_did_key("did:key:z1").is_err());
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn verify_prehash_accepts_low_s_and_rejects_tampered_or_high_s_for_secp256k1() {
        let secret = neco_secp::SecretKey::from_bytes([7; 32]).unwrap();
        let pub_bytes = secret.public_key().unwrap().to_sec1_bytes();
        let key = ParsedDidKey::new(KeyAlgorithm::Secp256k1, &pub_bytes).unwrap();
        let digest = [0x42; 32];
        let raw_sig = secret.sign_ecdsa_prehash(digest).unwrap().to_bytes();
        let sig = EcdsaSignature::from_bytes(&raw_sig).unwrap();

        assert!(key
            .verify_prehash(&digest, &sig, SRule::LowSRequired)
            .is_ok());

        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0x01;
        assert_eq!(
            key.verify_prehash(&wrong_digest, &sig, SRule::LowSRequired),
            Err(DidKeyVerifyFailure::SignatureMismatch {
                algorithm: KeyAlgorithm::Secp256k1
            })
        );

        let high_s_raw =
            crate::test_support::into_high_s(&raw_sig, &crate::test_support::SECP256K1_ORDER);
        let high_s = EcdsaSignature::from_bytes(&high_s_raw).unwrap();
        assert_eq!(
            key.verify_prehash(&digest, &high_s, SRule::LowSRequired),
            Err(DidKeyVerifyFailure::HighSRejected {
                algorithm: KeyAlgorithm::Secp256k1
            })
        );
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn verify_prehash_accepts_low_s_and_rejects_tampered_or_high_s_for_p256() {
        let secret = neco_p256::SecretKey::from_bytes([9; 32]).unwrap();
        let pub_bytes = secret.public_key().unwrap().to_sec1_bytes();
        let key = ParsedDidKey::new(KeyAlgorithm::P256, &pub_bytes).unwrap();
        let digest = [0x24; 32];
        let raw_sig = secret.sign_ecdsa_prehash(digest).unwrap().to_bytes();
        let sig = EcdsaSignature::from_bytes(&raw_sig).unwrap();

        assert!(key
            .verify_prehash(&digest, &sig, SRule::LowSRequired)
            .is_ok());

        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0x01;
        assert_eq!(
            key.verify_prehash(&wrong_digest, &sig, SRule::LowSRequired),
            Err(DidKeyVerifyFailure::SignatureMismatch {
                algorithm: KeyAlgorithm::P256
            })
        );

        let high_s_raw =
            crate::test_support::into_high_s(&raw_sig, &crate::test_support::P256_ORDER);
        let high_s = EcdsaSignature::from_bytes(&high_s_raw).unwrap();
        assert_eq!(
            key.verify_prehash(&digest, &high_s, SRule::LowSRequired),
            Err(DidKeyVerifyFailure::HighSRejected {
                algorithm: KeyAlgorithm::P256
            })
        );
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn verify_prehash_classifies() {
        use std::error::Error;

        let secp_signer = crate::test_support::TestSigner::secp256k1(11).unwrap();
        let p256_signer = crate::test_support::TestSigner::p256(12).unwrap();

        for (signer, algorithm, order) in [
            (
                &secp_signer,
                KeyAlgorithm::Secp256k1,
                crate::test_support::SECP256K1_ORDER,
            ),
            (
                &p256_signer,
                KeyAlgorithm::P256,
                crate::test_support::P256_ORDER,
            ),
        ] {
            let key = signer.parsed_key().unwrap();
            let digest = [0x5a; 32];
            let raw_sig = signer.sign_prehash(digest).unwrap();
            let sig = EcdsaSignature::from_bytes(&raw_sig).unwrap();
            assert!(key
                .verify_prehash(&digest, &sig, SRule::LowSRequired)
                .is_ok());

            let mut wrong_digest = digest;
            wrong_digest[0] ^= 0xff;
            assert_eq!(
                key.verify_prehash(&wrong_digest, &sig, SRule::LowSRequired),
                Err(DidKeyVerifyFailure::SignatureMismatch { algorithm })
            );

            let high_s_raw = crate::test_support::into_high_s(&raw_sig, &order);
            let high_s = EcdsaSignature::from_bytes(&high_s_raw).unwrap();
            assert_eq!(
                key.verify_prehash(&digest, &high_s, SRule::LowSRequired),
                Err(DidKeyVerifyFailure::HighSRejected { algorithm })
            );
            assert!(key
                .verify_prehash(&digest, &high_s, SRule::NormalizeHighS)
                .is_ok());

            let mut r_zero = raw_sig;
            r_zero[..32].fill(0);
            let r_zero_sig = EcdsaSignature::from_bytes(&r_zero).unwrap();
            assert_eq!(
                key.verify_prehash(&digest, &r_zero_sig, SRule::LowSRequired),
                Err(DidKeyVerifyFailure::ScalarOutOfRange {
                    component: Scalar::R
                })
            );

            let mut s_zero = raw_sig;
            s_zero[32..].fill(0);
            let s_zero_sig = EcdsaSignature::from_bytes(&s_zero).unwrap();
            assert_eq!(
                key.verify_prehash(&digest, &s_zero_sig, SRule::NormalizeHighS),
                Err(DidKeyVerifyFailure::ScalarOutOfRange {
                    component: Scalar::S
                })
            );

            let mut s_order = raw_sig;
            s_order[32..].copy_from_slice(&order);
            let s_order_sig = EcdsaSignature::from_bytes(&s_order).unwrap();
            assert_eq!(
                key.verify_prehash(&digest, &s_order_sig, SRule::LowSRequired),
                Err(DidKeyVerifyFailure::ScalarOutOfRange {
                    component: Scalar::S
                })
            );

            let mut invalid_point = [0x02; 33];
            invalid_point[1..].fill(0xff);
            assert_eq!(
                ParsedDidKey::new(algorithm, &invalid_point)
                    .unwrap_err()
                    .kind(),
                IdentityFailureKind::InvalidSyntax
            );
        }

        let secp_backend = DidKeyVerifyFailure::CurveBackend {
            algorithm: KeyAlgorithm::Secp256k1,
            source: CurveFailure::Secp(neco_secp::SecpError::InvalidSignature),
        };
        let secp_curve = secp_backend
            .source()
            .expect("CurveBackend must expose CurveFailure")
            .downcast_ref::<CurveFailure>()
            .expect("CurveFailure");
        assert!(secp_curve
            .source()
            .expect("CurveFailure must expose SecpError")
            .downcast_ref::<neco_secp::SecpError>()
            .is_some());

        let p256_backend = DidKeyVerifyFailure::CurveBackend {
            algorithm: KeyAlgorithm::P256,
            source: CurveFailure::P256(neco_p256::P256Error::InvalidSignature),
        };
        let p256_curve = p256_backend
            .source()
            .expect("CurveBackend must expose CurveFailure")
            .downcast_ref::<CurveFailure>()
            .expect("CurveFailure");
        assert!(p256_curve
            .source()
            .expect("CurveFailure must expose P256Error")
            .downcast_ref::<neco_p256::P256Error>()
            .is_some());
    }

    #[test]
    fn verify_prehash_returns_did_key_verify_failure() {
        let f: fn(
            &ParsedDidKey,
            &[u8; 32],
            &EcdsaSignature,
            SRule,
        ) -> Result<(), DidKeyVerifyFailure> = ParsedDidKey::verify_prehash;
        let _ = f;
    }

    #[test]
    fn rfc7515_a3_identity_rejects_high_s() {
        let (key, digest, sig) = rfc7515_a3_key_and_sig();
        assert_eq!(
            key.verify_prehash(&digest, &sig, SRule::LowSRequired),
            Err(DidKeyVerifyFailure::HighSRejected {
                algorithm: KeyAlgorithm::P256
            })
        );
    }

    #[test]
    fn rfc7515_a3_identity_normalizes_high_s() {
        let (key, digest, sig) = rfc7515_a3_key_and_sig();
        assert!(key
            .verify_prehash(&digest, &sig, SRule::NormalizeHighS)
            .is_ok());
    }

    #[test]
    fn did_key_curve_failure_keeps_curve_source() {
        use std::error::Error;

        let mut raw = vec![0xe7, 0x01];
        raw.push(0x02);
        raw.extend([0xff; 32]);
        let input = format!("did:key:z{}", base58btc_encode(&raw));
        let err = parse_did_key(&input).unwrap_err();
        assert_eq!(err.kind(), IdentityFailureKind::InvalidSyntax);
        assert_eq!(err.condition(), "invalid curve point");
        let inner = err
            .source()
            .unwrap()
            .downcast_ref::<IdentityFailure>()
            .unwrap();
        assert!(inner
            .source()
            .unwrap()
            .downcast_ref::<neco_secp::SecpError>()
            .is_some());
    }

    #[test]
    fn did_key_length_names_condition() {
        use std::error::Error;

        let mut raw = vec![0xe7, 0x01];
        raw.extend([0x02; 32]);
        let input = format!("did:key:z{}", base58btc_encode(&raw));
        let err = parse_did_key(&input).unwrap_err();
        assert_eq!(err.kind(), IdentityFailureKind::InvalidSyntax);
        assert_eq!(err.condition(), "compressed key must be 33 bytes");
        assert!(err.source().is_none());
    }
}
