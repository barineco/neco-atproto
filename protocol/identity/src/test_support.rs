// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use crate::did_key::{encode_did_key, KeyAlgorithm, ParsedDidKey};
use crate::failure::{IdentityFailure, IdentityFailureKind};

pub const SECP256K1_ORDER: [u8; 32] = crate::did_key::SECP256K1_ORDER;
pub const P256_ORDER: [u8; 32] = crate::did_key::P256_ORDER;

pub fn subtract_be_32(order: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
    crate::did_key::subtract_be_32(order, value)
}

pub fn into_high_s(signature: &[u8; 64], order: &[u8; 32]) -> [u8; 64] {
    let (r, s_slice) = signature.split_at(32);
    let mut s = [0u8; 32];
    s.copy_from_slice(s_slice);
    let flipped = subtract_be_32(order, &s);
    let mut high = [0u8; 64];
    let (out_r, out_s) = high.split_at_mut(32);
    out_r.copy_from_slice(r);
    out_s.copy_from_slice(&flipped);
    high
}

pub enum TestSigner {
    Secp256k1(neco_secp::SecretKey),
    P256(neco_p256::SecretKey),
}

impl TestSigner {
    pub fn secp256k1(seed: u8) -> Result<Self, IdentityFailure> {
        neco_secp::SecretKey::from_bytes([seed; 32])
            .map(Self::Secp256k1)
            .map_err(|err| {
                IdentityFailure::new(
                    IdentityFailureKind::Signature,
                    "test_signer",
                    "test_support",
                    "secret_key",
                    "invalid secp256k1 seed",
                )
                .with_source(err)
            })
    }

    pub fn p256(seed: u8) -> Result<Self, IdentityFailure> {
        neco_p256::SecretKey::from_bytes([seed; 32])
            .map(Self::P256)
            .map_err(|err| {
                IdentityFailure::new(
                    IdentityFailureKind::Signature,
                    "test_signer",
                    "test_support",
                    "secret_key",
                    "invalid P-256 seed",
                )
                .with_source(err)
            })
    }

    pub fn parsed_key(&self) -> Result<ParsedDidKey, IdentityFailure> {
        match self {
            Self::Secp256k1(secret) => {
                let bytes = secret
                    .public_key()
                    .map_err(|err| {
                        IdentityFailure::new(
                            IdentityFailureKind::Signature,
                            "test_signer",
                            "test_support",
                            "public_key",
                            "secp256k1 public key failed",
                        )
                        .with_source(err)
                    })?
                    .to_sec1_bytes();
                ParsedDidKey::new(KeyAlgorithm::Secp256k1, &bytes)
            }
            Self::P256(secret) => {
                let bytes = secret
                    .public_key()
                    .map_err(|err| {
                        IdentityFailure::new(
                            IdentityFailureKind::Signature,
                            "test_signer",
                            "test_support",
                            "public_key",
                            "P-256 public key failed",
                        )
                        .with_source(err)
                    })?
                    .to_sec1_bytes();
                ParsedDidKey::new(KeyAlgorithm::P256, &bytes)
            }
        }
    }

    pub fn did_key(&self) -> Result<String, IdentityFailure> {
        Ok(encode_did_key(&self.parsed_key()?))
    }

    pub fn alg(&self) -> &'static str {
        match self {
            Self::Secp256k1(_) => "ES256K",
            Self::P256(_) => "ES256",
        }
    }

    pub fn order(&self) -> &'static [u8; 32] {
        match self {
            Self::Secp256k1(_) => &SECP256K1_ORDER,
            Self::P256(_) => &P256_ORDER,
        }
    }

    pub fn sign_prehash(&self, digest: [u8; 32]) -> Result<[u8; 64], IdentityFailure> {
        match self {
            Self::Secp256k1(secret) => secret
                .sign_ecdsa_prehash(digest)
                .map(|sig| sig.to_bytes())
                .map_err(|err| {
                    IdentityFailure::new(
                        IdentityFailureKind::Signature,
                        "test_signer",
                        "test_support",
                        "sign_prehash",
                        "secp256k1 signing failed",
                    )
                    .with_source(err)
                }),
            Self::P256(secret) => secret
                .sign_ecdsa_prehash(digest)
                .map(|sig| sig.to_bytes())
                .map_err(|err| {
                    IdentityFailure::new(
                        IdentityFailureKind::Signature,
                        "test_signer",
                        "test_support",
                        "sign_prehash",
                        "P-256 signing failed",
                    )
                    .with_source(err)
                }),
        }
    }

    pub fn sign_jwt(
        &self,
        header_json: &[u8],
        claims_json: &[u8],
    ) -> Result<String, IdentityFailure> {
        let encoded_header = neco_base64::encode_url(header_json);
        let encoded_claims = neco_base64::encode_url(claims_json);
        let signing_input = format!("{encoded_header}.{encoded_claims}");
        let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).map_err(|err| {
            IdentityFailure::new(
                IdentityFailureKind::Signature,
                "test_signer",
                "test_support",
                "digest",
                "SHA-256 digest failed",
            )
            .with_source(err)
        })?;
        let signature = self.sign_prehash(digest)?;
        Ok(format!(
            "{signing_input}.{}",
            neco_base64::encode_url(&signature)
        ))
    }

    pub fn sign_jwt_high_s(
        &self,
        header_json: &[u8],
        claims_json: &[u8],
    ) -> Result<String, IdentityFailure> {
        let encoded_header = neco_base64::encode_url(header_json);
        let encoded_claims = neco_base64::encode_url(claims_json);
        let signing_input = format!("{encoded_header}.{encoded_claims}");
        let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).map_err(|err| {
            IdentityFailure::new(
                IdentityFailureKind::Signature,
                "test_signer",
                "test_support",
                "digest",
                "SHA-256 digest failed",
            )
            .with_source(err)
        })?;
        let signature = into_high_s(&self.sign_prehash(digest)?, self.order());
        Ok(format!(
            "{signing_input}.{}",
            neco_base64::encode_url(&signature)
        ))
    }
}
