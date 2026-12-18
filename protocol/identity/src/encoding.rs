#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EncodingCondition {
    InvalidCharacter,
}

impl std::fmt::Display for EncodingCondition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCharacter => f.write_str("invalid character in encoded value"),
        }
    }
}

impl std::error::Error for EncodingCondition {}

const BASE58BTC_ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub(crate) fn base58btc_encode(input: &[u8]) -> String {
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();

    let mut digits: Vec<u8> = Vec::new();
    for &byte in input {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut() {
            let acc = u32::from(*digit) * 256 + carry;
            *digit = (acc % 58) as u8;
            carry = acc / 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let alphabet = BASE58BTC_ALPHABET.as_bytes();
    let mut result = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        result.push('1');
    }
    for &digit in digits.iter().rev() {
        if let Some(&ch) = alphabet.get(usize::from(digit)) {
            result.push(ch as char);
        }
    }
    result
}

pub(crate) fn base58btc_decode(input: &str) -> Result<Vec<u8>, EncodingCondition> {
    let leading_zeroes = input.chars().take_while(|&ch| ch == '1').count();
    let mut decoded = Vec::<u8>::new();

    for ch in input.chars() {
        let value = BASE58BTC_ALPHABET
            .find(ch)
            .ok_or(EncodingCondition::InvalidCharacter)?;
        let mut carry = value as u32;

        for byte in decoded.iter_mut().rev() {
            let acc = u32::from(*byte) * 58 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }

        while carry > 0 {
            decoded.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }

    if leading_zeroes > 0 {
        let mut output = vec![0; leading_zeroes];
        output.extend(decoded);
        return Ok(output);
    }

    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::EncodingCondition;
    use super::{base58btc_decode, base58btc_encode};

    #[test]
    fn base58btc_encodes_leading_zero_bytes() {
        assert_eq!(base58btc_encode(&[0, 0]), "11");
    }

    #[test]
    fn base58btc_encodes_payload_bytes() {
        assert_eq!(base58btc_encode(b"abc"), "ZiCa");
    }

    #[test]
    fn base58btc_encode_decode_roundtrip() {
        let payload: Vec<u8> = (0..35u8).collect();
        let encoded = base58btc_encode(&payload);
        let decoded = base58btc_decode(&encoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn base58btc_decodes_leading_zero_bytes() {
        assert_eq!(base58btc_decode("11").unwrap(), vec![0, 0]);
    }

    #[test]
    fn base58btc_decodes_payload_bytes() {
        assert_eq!(base58btc_decode("ZiCa").unwrap(), b"abc".to_vec());
    }

    #[test]
    fn base58btc_rejects_invalid_characters() {
        assert_eq!(
            base58btc_decode("0").unwrap_err(),
            EncodingCondition::InvalidCharacter
        );
    }

    #[test]
    fn encode_url_matches_rfc4648_vectors() {
        assert_eq!(neco_base64::encode_url(b""), "");
        assert_eq!(neco_base64::encode_url(b"f"), "Zg");
        assert_eq!(neco_base64::encode_url(b"fo"), "Zm8");
        assert_eq!(neco_base64::encode_url(b"foo"), "Zm9v");
        assert_eq!(neco_base64::encode_url(b"foob"), "Zm9vYg");
        assert_eq!(neco_base64::encode_url(b"fooba"), "Zm9vYmE");
        assert_eq!(neco_base64::encode_url(b"foobar"), "Zm9vYmFy");
    }
}
