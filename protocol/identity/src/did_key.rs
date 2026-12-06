use crate::encoding::{base58btc_decode, base58btc_encode};
use crate::failure::{IdentityFailure, IdentityFailureKind};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDidKey {
    algorithm: KeyAlgorithm,
    compressed_public_key: [u8; 33],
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
        if !matches!(key[0], 2 | 3) {
            return Err(fail("compressed SEC1 prefix required"));
        }
        match algorithm {
            KeyAlgorithm::Secp256k1 => {
                neco_secp::PublicKey::from_sec1_bytes(key)
                    .map_err(|_| fail("invalid secp256k1 point"))?;
            }
            KeyAlgorithm::P256 => {
                neco_p256::PublicKey::from_sec1_bytes(key)
                    .map_err(|_| fail("invalid P-256 point"))?;
            }
        }
        Ok(Self {
            algorithm,
            compressed_public_key: *key,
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
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), IdentityFailure> {
        let fail = |locator, condition| {
            IdentityFailure::new(
                IdentityFailureKind::Signature,
                "verify_prehash",
                "supplied did:key",
                locator,
                condition,
            )
        };
        match self.algorithm {
            KeyAlgorithm::Secp256k1 => {
                let public = neco_secp::PublicKey::from_sec1_bytes(&self.compressed_public_key)
                    .map_err(|e| {
                        fail("public_key", "invalid secp256k1 public key")
                            .with_witness(format!("{e:?}"))
                    })?;
                public
                    .verify_ecdsa_prehash(
                        *digest,
                        &neco_secp::EcdsaSignature::from_bytes(*signature),
                    )
                    .map_err(|e| {
                        fail("signature", "secp256k1 low-S ECDSA verification failed")
                            .with_witness(format!("{e:?}"))
                    })
            }
            KeyAlgorithm::P256 => {
                let public = neco_p256::PublicKey::from_sec1_bytes(&self.compressed_public_key)
                    .map_err(|e| {
                        fail("public_key", "invalid P-256 public key")
                            .with_witness(format!("{e:?}"))
                    })?;
                public
                    .verify_ecdsa_prehash(
                        *digest,
                        &neco_p256::EcdsaSignature::from_bytes(*signature),
                    )
                    .map_err(|e| {
                        fail("signature", "P-256 low-S ECDSA verification failed")
                            .with_witness(format!("{e:?}"))
                    })
            }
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
        .with_witness(input)
    };
    let encoded = input
        .strip_prefix("did:key:z")
        .ok_or_else(|| fail("base58btc did:key prefix required"))?;
    let decoded = base58btc_decode(encoded).map_err(|e| {
        fail("invalid base58btc").with_cause(IdentityFailure::new(
            IdentityFailureKind::InvalidSyntax,
            "decode_base58btc",
            "supplied did:key",
            "multibase",
            format!("{e:?}"),
        ))
    })?;
    let algorithm = if decoded.starts_with(&[0xe7, 0x01]) {
        KeyAlgorithm::Secp256k1
    } else if decoded.starts_with(&[0x80, 0x24]) {
        KeyAlgorithm::P256
    } else {
        return Err(fail("unsupported key multicodec"));
    };
    let bytes: [u8; 33] = decoded[2..]
        .try_into()
        .map_err(|_| fail("compressed key must be 33 bytes"))?;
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
        .with_witness(input));
    }
    let mut x = [0; 32];
    x.copy_from_slice(&key.compressed_public_key[1..]);
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn subtract_be_32(order: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0u16;
        for index in (0..32).rev() {
            let lhs = u16::from(order[index]);
            let rhs = u16::from(value[index]) + borrow;
            if lhs >= rhs {
                out[index] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                out[index] = (lhs + 256 - rhs) as u8;
                borrow = 1;
            }
        }
        out
    }

    fn into_high_s(signature: &[u8; 64], order: &[u8; 32]) -> [u8; 64] {
        let mut s = [0u8; 32];
        s.copy_from_slice(&signature[32..]);
        let flipped_s = subtract_be_32(order, &s);
        let mut high = *signature;
        high[32..].copy_from_slice(&flipped_s);
        high
    }

    #[test]
    fn verify_prehash_accepts_low_s_and_rejects_tampered_or_high_s_for_secp256k1() {
        const SECP256K1_ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let secret = neco_secp::SecretKey::from_bytes([7; 32]).unwrap();
        let pub_bytes = secret.public_key().unwrap().to_sec1_bytes();
        let key = ParsedDidKey::new(KeyAlgorithm::Secp256k1, &pub_bytes).unwrap();
        let digest = [0x42; 32];
        let sig = secret.sign_ecdsa_prehash(digest).unwrap().to_bytes();

        assert!(key.verify_prehash(&digest, &sig).is_ok());

        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0x01;
        assert_eq!(
            key.verify_prehash(&wrong_digest, &sig).unwrap_err().kind(),
            IdentityFailureKind::Signature
        );

        let high_s = into_high_s(&sig, &SECP256K1_ORDER);
        assert_eq!(
            key.verify_prehash(&digest, &high_s).unwrap_err().kind(),
            IdentityFailureKind::Signature
        );
    }

    #[test]
    fn verify_prehash_accepts_low_s_and_rejects_tampered_or_high_s_for_p256() {
        const P256_ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        let secret = neco_p256::SecretKey::from_bytes([9; 32]).unwrap();
        let pub_bytes = secret.public_key().unwrap().to_sec1_bytes();
        let key = ParsedDidKey::new(KeyAlgorithm::P256, &pub_bytes).unwrap();
        let digest = [0x24; 32];
        let sig = secret.sign_ecdsa_prehash(digest).unwrap().to_bytes();

        assert!(key.verify_prehash(&digest, &sig).is_ok());

        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0x01;
        assert_eq!(
            key.verify_prehash(&wrong_digest, &sig).unwrap_err().kind(),
            IdentityFailureKind::Signature
        );

        let high_s = into_high_s(&sig, &P256_ORDER);
        assert_eq!(
            key.verify_prehash(&digest, &high_s).unwrap_err().kind(),
            IdentityFailureKind::Signature
        );
    }
}
