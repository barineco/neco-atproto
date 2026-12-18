// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureLength {
    pub actual: usize,
}

impl SignatureLength {
    pub fn actual(&self) -> usize {
        self.actual
    }
}

impl fmt::Display for SignatureLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "expected 64-byte ECDSA signature, got {} bytes",
            self.actual
        )
    }
}

impl std::error::Error for SignatureLength {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaSignature {
    bytes: [u8; 64],
}

impl EcdsaSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignatureLength> {
        if let Ok(arr) = <[u8; 64]>::try_from(bytes) {
            Ok(Self { bytes: arr })
        } else {
            Err(SignatureLength {
                actual: bytes.len(),
            })
        }
    }

    pub fn from_array(bytes: [u8; 64]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_signature_rejects_wrong_length() {
        assert_eq!(
            EcdsaSignature::from_bytes(&[0x11; 63]),
            Err(SignatureLength { actual: 63 })
        );
        assert_eq!(
            EcdsaSignature::from_bytes(&[0x11; 65]),
            Err(SignatureLength { actual: 65 })
        );
        let sig = EcdsaSignature::from_bytes(&[0x11; 64]).expect("64 bytes accepted");
        assert_eq!(sig.as_bytes(), &[0x11; 64]);
        let arr_sig = EcdsaSignature::from_array([0x22; 64]);
        assert_eq!(arr_sig.as_bytes(), &[0x22; 64]);
    }
}
