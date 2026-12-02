#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EncodingCondition {
    InvalidCharacter,
    NoncanonicalSignature,
}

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
        result.push(alphabet[digit as usize] as char);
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

/// Base64url encoding without padding (RFC 4648 §5).
pub(crate) fn base64url_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    let mut output = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut index = 0;
    while index + 3 <= input.len() {
        let chunk = (u32::from(input[index]) << 16)
            | (u32::from(input[index + 1]) << 8)
            | u32::from(input[index + 2]);
        output.push(ALPHABET[((chunk >> 18) & 0x3f) as usize] as char);
        output.push(ALPHABET[((chunk >> 12) & 0x3f) as usize] as char);
        output.push(ALPHABET[((chunk >> 6) & 0x3f) as usize] as char);
        output.push(ALPHABET[(chunk & 0x3f) as usize] as char);
        index += 3;
    }

    match input.len() - index {
        0 => {}
        1 => {
            let chunk = u32::from(input[index]) << 16;
            output.push(ALPHABET[((chunk >> 18) & 0x3f) as usize] as char);
            output.push(ALPHABET[((chunk >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let chunk = (u32::from(input[index]) << 16) | (u32::from(input[index + 1]) << 8);
            output.push(ALPHABET[((chunk >> 18) & 0x3f) as usize] as char);
            output.push(ALPHABET[((chunk >> 12) & 0x3f) as usize] as char);
            output.push(ALPHABET[((chunk >> 6) & 0x3f) as usize] as char);
        }
        _ => unreachable!("base64url remainder must be < 3"),
    }

    output
}

fn decode_base64url_bytes(input: &str) -> Result<Vec<u8>, EncodingCondition> {
    let unpadded = input;
    if unpadded.chars().any(|ch| ch == '=') {
        return Err(EncodingCondition::InvalidCharacter);
    }

    match unpadded.len() % 4 {
        0..=3 => {}
        _ => return Err(EncodingCondition::InvalidCharacter),
    }
    if unpadded.len() % 4 == 1 {
        return Err(EncodingCondition::InvalidCharacter);
    }

    let mut output = Vec::with_capacity((unpadded.len() * 3) / 4);
    let bytes = unpadded.as_bytes();
    let mut index = 0;

    while index + 4 <= bytes.len() {
        let a = base64url_value(bytes[index])?;
        let b = base64url_value(bytes[index + 1])?;
        let c = base64url_value(bytes[index + 2])?;
        let d = base64url_value(bytes[index + 3])?;
        output.push((a << 2) | (b >> 4));
        output.push(((b & 0x0f) << 4) | (c >> 2));
        output.push(((c & 0x03) << 6) | d);
        index += 4;
    }

    match bytes.len() - index {
        0 => {}
        2 => {
            let a = base64url_value(bytes[index])?;
            let b = base64url_value(bytes[index + 1])?;
            output.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = base64url_value(bytes[index])?;
            let b = base64url_value(bytes[index + 1])?;
            let c = base64url_value(bytes[index + 2])?;
            output.push((a << 2) | (b >> 4));
            output.push(((b & 0x0f) << 4) | (c >> 2));
        }
        _ => return Err(EncodingCondition::InvalidCharacter),
    }

    Ok(output)
}

/// パディングと非ゼロの末尾余りビットを拒否する Base64url デコーダー。
pub(crate) fn base64url_decode_strict(input: &str) -> Result<Vec<u8>, EncodingCondition> {
    if input.contains('=') {
        return Err(EncodingCondition::NoncanonicalSignature);
    }

    let remainder = input.len() % 4;
    if remainder == 1 {
        return Err(EncodingCondition::NoncanonicalSignature);
    }

    if remainder > 0 {
        let last = *input
            .as_bytes()
            .last()
            .ok_or(EncodingCondition::NoncanonicalSignature)?;
        let val = base64url_value(last).map_err(|_| EncodingCondition::NoncanonicalSignature)?;
        let padding_bits = match remainder {
            2 => 4,
            3 => 2,
            _ => 0,
        };
        let mask = (1u8 << padding_bits) - 1;
        if val & mask != 0 {
            return Err(EncodingCondition::NoncanonicalSignature);
        }
    }

    decode_base64url_bytes(input)
}

fn base64url_value(byte: u8) -> Result<u8, EncodingCondition> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(EncodingCondition::InvalidCharacter),
    }
}

#[cfg(test)]
mod tests {
    use super::EncodingCondition;
    use super::{base58btc_decode, base58btc_encode, base64url_decode_strict};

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
    fn base64url_decodes_without_padding() {
        assert_eq!(base64url_decode_strict("YWJj").unwrap(), b"abc".to_vec());
    }

    #[test]
    fn base64url_encode_decode_roundtrip() {
        use super::base64url_encode;
        let payload: Vec<u8> = (0..64u8).collect();
        let encoded = base64url_encode(&payload);
        let decoded = base64url_decode_strict(&encoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn base64url_encode_matches_rfc_vectors() {
        use super::base64url_encode;
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
        assert_eq!(base64url_encode(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn base64url_rejects_padding() {
        assert!(base64url_decode_strict("YQ==").is_err());
    }

    #[test]
    fn base64url_rejects_invalid_characters() {
        assert_eq!(
            base64url_decode_strict("YWJj+").unwrap_err(),
            EncodingCondition::NoncanonicalSignature
        );
    }
}
