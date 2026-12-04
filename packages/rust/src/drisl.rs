use serde_json::{json, Value};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceEvidence {
    pub repository: &'static str,
    pub revision: &'static str,
    pub path: &'static str,
    pub first_line: usize,
    pub last_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeFailure {
    pub operation: &'static str,
    pub phase: &'static str,
    pub condition: &'static str,
    pub offset: Option<usize>,
    pub source_evidence: SourceEvidence,
}

impl DecodeFailure {
    pub fn to_normalized_json(&self) -> Value {
        json!({"kind": "failure", "operation": self.operation, "phase": self.phase,
            "condition": self.condition, "offset": self.offset})
    }
}

impl fmt::Display for DecodeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}: {} at {:?}",
            self.operation, self.phase, self.condition, self.offset
        )
    }
}

impl std::error::Error for DecodeFailure {}

pub(crate) fn failure(
    operation: &'static str,
    phase: &'static str,
    condition: &'static str,
    offset: Option<usize>,
) -> DecodeFailure {
    let source_evidence = match condition {
        "max_bytes" | "max_blocks" | "max_block_bytes" => {
            evidence("src/app/[locale]/specs/repository/en.mdx", 161, 167)
        }
        "integer_range" | "float_not_allowed" => {
            evidence("src/app/[locale]/specs/data-model/en.mdx", 29, 46)
        }
        "cid_profile" => evidence("src/app/[locale]/specs/data-model/en.mdx", 134, 145),
        "invalid_utf8" => evidence("src/app/[locale]/specs/data-model/en.mdx", 36, 36),
        "negative_zero" => evidence("drisl.md", 18, 20),
        "truncated_varint"
        | "truncated_header"
        | "truncated_section"
        | "invalid_header"
        | "invalid_version"
        | "invalid_roots"
        | "truncated_cid"
        | "invalid_cid_version" => evidence("specs/transport/car/carv1/index.md", 54, 116),
        "invalid_frame_header" | "missing_type" | "invalid_payload" | "invalid_error" => {
            evidence("src/app/[locale]/specs/event-stream/en.mdx", 48, 68)
        }
        "invalid_cid" => evidence("specs/codecs/dag-cbor/spec.md", 35, 39),
        "invalid_map_key" => evidence("specs/codecs/dag-cbor/spec.md", 41, 43),
        "invalid_cbor_argument" => evidence("specs/codecs/dag-cbor/spec.md", 21, 23),
        _ => evidence("specs/codecs/dag-cbor/spec.md", 49, 66),
    };
    DecodeFailure {
        operation,
        phase,
        condition,
        offset,
        source_evidence,
    }
}

fn evidence(path: &'static str, first_line: usize, last_line: usize) -> SourceEvidence {
    let (repository, revision) = if path.starts_with("src/app/") {
        (
            "bluesky-social/atproto-website",
            "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15",
        )
    } else if path == "drisl.md" {
        (
            "dasl.ing/dasl.ing",
            "74f3673af6fcee7610a23c6741523ca5a467a958",
        )
    } else {
        ("ipld/ipld", "ed4042af4548aa925fa2831a4cf608029a6f8673")
    };
    SourceEvidence {
        repository,
        revision,
        path,
        first_line,
        last_line,
    }
}

#[derive(Debug)]
pub enum DrislValue<'a> {
    Null,
    Boolean(bool),
    Integer(i128),
    Float(f64),
    String(&'a str),
    Bytes(&'a [u8]),
    Link(&'a [u8]),
    List(Vec<DrislValue<'a>>),
    Map(Vec<(&'a str, DrislValue<'a>)>),
}

impl Drop for DrislValue<'_> {
    fn drop(&mut self) {
        let mut worklist = Vec::new();
        match self {
            Self::List(values) => worklist.append(values),
            Self::Map(entries) => {
                for (_, value) in entries.drain(..) {
                    worklist.push(value);
                }
            }
            _ => return,
        }
        while let Some(mut item) = worklist.pop() {
            match &mut item {
                Self::List(values) => worklist.append(values),
                Self::Map(entries) => {
                    for (_, value) in entries.drain(..) {
                        worklist.push(value);
                    }
                }
                _ => {}
            }
        }
    }
}

impl PartialEq for DrislValue<'_> {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((left, right)) = stack.pop() {
            match (left, right) {
                (Self::Null, Self::Null) => {}
                (Self::Boolean(a), Self::Boolean(b)) if a == b => {}
                (Self::Integer(a), Self::Integer(b)) if a == b => {}
                (Self::Float(a), Self::Float(b)) if a == b => {}
                (Self::String(a), Self::String(b)) if a == b => {}
                (Self::Bytes(a), Self::Bytes(b)) if a == b => {}
                (Self::Link(a), Self::Link(b)) if a == b => {}
                (Self::List(a), Self::List(b)) if a.len() == b.len() => {
                    for (la, lb) in a.iter().zip(b.iter()) {
                        stack.push((la, lb));
                    }
                }
                (Self::Map(a), Self::Map(b)) if a.len() == b.len() => {
                    for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
                        if ka != kb {
                            return false;
                        }
                        stack.push((va, vb));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

impl DrislValue<'_> {
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find_map(|(name, value)| (*name == key).then_some(value)),
            _ => None,
        }
    }

    pub fn to_normalized_json(&self) -> Result<Value, DecodeFailure> {
        self.to_at_json("com.atproto.sync.subscribeRepos")
    }

    fn check_at_scalar(&self, operation: &'static str) -> Result<(), DecodeFailure> {
        let condition = match self {
            Self::Integer(value) if i64::try_from(*value).is_err() => Some("integer_range"),
            Self::Float(_) => Some("float_not_allowed"),
            Self::Link(value)
                if value.len() != 36
                    || value[0] != 1
                    || !matches!(value[1], 0x55 | 0x71)
                    || value[2..4] != [0x12, 0x20] =>
            {
                Some("cid_profile")
            }
            _ => None,
        };
        match condition {
            Some(condition) => Err(failure(operation, "message", condition, None)),
            None => Ok(()),
        }
    }

    pub(crate) fn validate_at_model(&self, operation: &'static str) -> Result<(), DecodeFailure> {
        let mut stack = vec![self];
        while let Some(current) = stack.pop() {
            current.check_at_scalar(operation)?;
            match current {
                Self::List(values) => {
                    for value in values.iter().rev() {
                        stack.push(value);
                    }
                }
                Self::Map(values) => {
                    for (_, value) in values.iter().rev() {
                        stack.push(value);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn to_at_json(&self, operation: &'static str) -> Result<Value, DecodeFailure> {
        enum Frame<'a> {
            List {
                remaining: usize,
                items: Vec<Value>,
            },
            Map {
                remaining: usize,
                keys: Vec<&'a str>,
                entries: serde_json::Map<String, Value>,
            },
        }
        let mut work: Vec<&DrislValue<'_>> = vec![self];
        let mut frames: Vec<Frame<'_>> = Vec::new();
        while let Some(current) = work.pop() {
            current.check_at_scalar(operation)?;
            let mut produced = match current {
                Self::Null => Value::Null,
                Self::Boolean(value) => json!(value),
                Self::Integer(value) => json!(*value as i64),
                Self::Float(value) => json!(value),
                Self::String(value) => json!(value),
                Self::Bytes(value) => json!({"$bytes": base64(value)}),
                Self::Link(value) => json!({"$link": cid_string(value)}),
                Self::List(values) if !values.is_empty() => {
                    frames.push(Frame::List {
                        remaining: values.len(),
                        items: Vec::with_capacity(values.len()),
                    });
                    for value in values.iter().rev() {
                        work.push(value);
                    }
                    continue;
                }
                Self::List(_) => Value::Array(Vec::new()),
                Self::Map(values) if !values.is_empty() => {
                    let mut keys = Vec::with_capacity(values.len());
                    for (key, value) in values.iter().rev() {
                        keys.push(*key);
                        work.push(value);
                    }
                    frames.push(Frame::Map {
                        remaining: values.len(),
                        keys,
                        entries: serde_json::Map::with_capacity(values.len()),
                    });
                    continue;
                }
                Self::Map(_) => Value::Object(serde_json::Map::new()),
            };
            loop {
                match frames.pop() {
                    None => return Ok(produced),
                    Some(Frame::List {
                        mut remaining,
                        mut items,
                    }) => {
                        items.push(produced);
                        remaining -= 1;
                        if remaining == 0 {
                            produced = Value::Array(items);
                        } else {
                            frames.push(Frame::List { remaining, items });
                            break;
                        }
                    }
                    Some(Frame::Map {
                        mut remaining,
                        mut keys,
                        mut entries,
                    }) => {
                        if let Some(key) = keys.pop() {
                            entries.insert(key.to_owned(), produced);
                        }
                        remaining -= 1;
                        if remaining == 0 {
                            produced = Value::Object(entries);
                        } else {
                            frames.push(Frame::Map {
                                remaining,
                                keys,
                                entries,
                            });
                            break;
                        }
                    }
                }
            }
        }
        Err(failure(operation, "message", "invalid_payload", None))
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        result.push(DIGITS[(a >> 2) as usize] as char);
        let b = chunk.get(1).copied().unwrap_or(0);
        result.push(DIGITS[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        if chunk.len() > 1 {
            let c = chunk.get(2).copied().unwrap_or(0);
            result.push(DIGITS[(((b & 15) << 2) | (c >> 6)) as usize] as char);
            if chunk.len() > 2 {
                result.push(DIGITS[(c & 63) as usize] as char);
            }
        }
    }
    result
}

pub(crate) fn cid_string(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut result = String::with_capacity(1 + (bytes.len() * 8).div_ceil(5));
    result.push('b');
    let mut bits = 0u32;
    let mut count = 0;
    for &byte in bytes {
        bits = (bits << 8) | u32::from(byte);
        count += 8;
        while count >= 5 {
            count -= 5;
            result.push(DIGITS[((bits >> count) & 31) as usize] as char);
        }
    }
    if count > 0 {
        result.push(DIGITS[((bits << (5 - count)) & 31) as usize] as char);
    }
    result
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CborProfile {
    DagCbor,
    Drisl,
}

pub fn decode_drisl(bytes: &[u8]) -> Result<DrislValue<'_>, DecodeFailure> {
    decode_exact(bytes, "drisl", "drisl", 0, CborProfile::Drisl)
}

pub(crate) fn decode_exact<'a>(
    bytes: &'a [u8],
    operation: &'static str,
    phase: &'static str,
    base: usize,
    profile: CborProfile,
) -> Result<DrislValue<'a>, DecodeFailure> {
    let (value, consumed) = decode_prefix(bytes, operation, phase, base, profile)?;
    if consumed != bytes.len() {
        return Err(failure(
            operation,
            phase,
            "trailing_bytes",
            Some(base + consumed),
        ));
    }
    Ok(value)
}

pub(crate) fn decode_prefix<'a>(
    bytes: &'a [u8],
    operation: &'static str,
    phase: &'static str,
    base: usize,
    profile: CborProfile,
) -> Result<(DrislValue<'a>, usize), DecodeFailure> {
    let mut parser = Parser {
        bytes,
        position: 0,
        operation,
        phase,
        base,
        profile,
    };
    let value = parser.value()?;
    Ok((value, parser.position))
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
    operation: &'static str,
    phase: &'static str,
    base: usize,
    profile: CborProfile,
}

impl<'a> Parser<'a> {
    fn fail(&self, condition: &'static str, offset: usize) -> DecodeFailure {
        failure(
            self.operation,
            self.phase,
            condition,
            Some(self.base + offset),
        )
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], DecodeFailure> {
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| self.fail("truncated_cbor", self.position))?;
        let bytes = &self.bytes[self.position..end];
        self.position = end;
        Ok(bytes)
    }

    fn argument(&mut self, minor: u8, start: usize) -> Result<u64, DecodeFailure> {
        let (width, minimum) = match minor {
            0..=23 => return Ok(u64::from(minor)),
            24 => (1, 24),
            25 => (2, 256),
            26 => (4, 65536),
            27 => (8, 4294967296),
            31 => return Err(self.fail("indefinite_length", start)),
            _ => return Err(self.fail("invalid_cbor_argument", start)),
        };
        let value = self
            .take(width)
            .map_err(|_| self.fail("truncated_cbor", start))?
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
        if value < minimum {
            return Err(self.fail("non_minimal", start));
        }
        Ok(value)
    }

    fn value(&mut self) -> Result<DrislValue<'a>, DecodeFailure> {
        enum Container<'a> {
            List {
                remaining: u64,
                values: Vec<DrislValue<'a>>,
            },
            Map {
                remaining: u64,
                entries: Vec<(&'a str, DrislValue<'a>)>,
                previous: Option<&'a str>,
                key: Option<&'a str>,
                key_start: usize,
            },
            Tag {
                start: usize,
            },
        }
        let mut stack: Vec<Container<'a>> = Vec::new();
        loop {
            if let Some(Container::Map {
                key: None,
                key_start,
                ..
            }) = stack.last_mut()
            {
                *key_start = self.position;
            }
            let start = self.position;
            let token = self.take(1)?[0];
            let major = token >> 5;
            let minor = token & 31;
            let mut value = if major == 7 {
                match minor {
                    20 => DrislValue::Boolean(false),
                    21 => DrislValue::Boolean(true),
                    22 => DrislValue::Null,
                    25 | 26 => return Err(self.fail("invalid_float_width", start)),
                    27 => {
                        let mut raw = [0; 8];
                        raw.copy_from_slice(
                            self.take(8)
                                .map_err(|_| self.fail("truncated_cbor", start))?,
                        );
                        let number = f64::from_be_bytes(raw);
                        if !number.is_finite() {
                            return Err(self.fail("non_finite_float", start));
                        } else if self.profile == CborProfile::Drisl
                            && number == 0.0
                            && number.is_sign_negative()
                        {
                            return Err(self.fail("negative_zero", start));
                        } else {
                            DrislValue::Float(number)
                        }
                    }
                    31 => return Err(self.fail("indefinite_length", start)),
                    28..=30 => return Err(self.fail("invalid_cbor_argument", start)),
                    _ => return Err(self.fail("invalid_simple", start)),
                }
            } else {
                let argument = self.argument(minor, start)?;
                match major {
                    0 | 1 => {
                        let integer = i128::from(argument);
                        DrislValue::Integer(if major == 0 { integer } else { -1 - integer })
                    }
                    2 | 3 => {
                        let length = usize::try_from(argument)
                            .map_err(|_| self.fail("truncated_cbor", start))?;
                        let bytes = self
                            .take(length)
                            .map_err(|_| self.fail("truncated_cbor", start))?;
                        if major == 2 {
                            DrislValue::Bytes(bytes)
                        } else {
                            DrislValue::String(
                                std::str::from_utf8(bytes)
                                    .map_err(|_| self.fail("invalid_utf8", start))?,
                            )
                        }
                    }
                    4 => {
                        if argument == 0 {
                            DrislValue::List(Vec::new())
                        } else {
                            stack.push(Container::List {
                                remaining: argument,
                                values: Vec::new(),
                            });
                            continue;
                        }
                    }
                    5 => {
                        if argument == 0 {
                            DrislValue::Map(Vec::new())
                        } else {
                            stack.push(Container::Map {
                                remaining: argument,
                                entries: Vec::new(),
                                previous: None,
                                key: None,
                                key_start: 0,
                            });
                            continue;
                        }
                    }
                    6 => {
                        if argument != 42 {
                            return Err(self.fail("invalid_tag", start));
                        }
                        stack.push(Container::Tag { start });
                        continue;
                    }
                    _ => return Err(self.fail("invalid_simple", start)),
                }
            };
            loop {
                match stack.pop() {
                    None => return Ok(value),
                    Some(Container::Tag { start: tag_start }) => {
                        let encoded = match value {
                            DrislValue::Bytes(encoded) => encoded,
                            _ => return Err(self.fail("invalid_cid", tag_start)),
                        };
                        if encoded.first() != Some(&0) {
                            return Err(self.fail("invalid_cid", tag_start));
                        }
                        let cid = &encoded[1..];
                        let end =
                            cid_end(cid, 0).map_err(|condition| self.fail(condition, tag_start))?;
                        if end != cid.len() {
                            return Err(self.fail("invalid_cid", tag_start));
                        }
                        value = DrislValue::Link(cid);
                    }
                    Some(Container::List {
                        mut remaining,
                        mut values,
                    }) => {
                        values.push(value);
                        remaining -= 1;
                        if remaining == 0 {
                            value = DrislValue::List(values);
                        } else {
                            stack.push(Container::List { remaining, values });
                            break;
                        }
                    }
                    Some(Container::Map {
                        mut remaining,
                        mut entries,
                        mut previous,
                        mut key,
                        key_start,
                    }) => {
                        if let Some(active_key) = key.take() {
                            entries.push((active_key, value));
                            remaining -= 1;
                            if remaining == 0 {
                                value = DrislValue::Map(entries);
                            } else {
                                stack.push(Container::Map {
                                    remaining,
                                    entries,
                                    previous,
                                    key,
                                    key_start,
                                });
                                break;
                            }
                        } else {
                            let parsed_key = match value {
                                DrislValue::String(parsed_key) => parsed_key,
                                _ => return Err(self.fail("invalid_map_key", key_start)),
                            };
                            if entries
                                .binary_search_by(|(prior, _)| {
                                    (prior.len(), prior.as_bytes())
                                        .cmp(&(parsed_key.len(), parsed_key.as_bytes()))
                                })
                                .is_ok()
                            {
                                return Err(self.fail("duplicate_map_key", key_start));
                            }
                            if let Some(prior) = previous {
                                if (prior.len(), prior.as_bytes())
                                    >= (parsed_key.len(), parsed_key.as_bytes())
                                {
                                    return Err(self.fail("map_key_order", key_start));
                                }
                            }
                            previous = Some(parsed_key);
                            key = Some(parsed_key);
                            stack.push(Container::Map {
                                remaining,
                                entries,
                                previous,
                                key,
                                key_start,
                            });
                            break;
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn varint(bytes: &[u8], position: &mut usize) -> Result<u64, &'static str> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut overflow = false;
    loop {
        let byte = *bytes.get(*position).ok_or("truncated_varint")?;
        *position += 1;
        let low = byte & 127;
        if shift < 63 || (shift == 63 && low <= 1) {
            value |= u64::from(low) << shift;
        } else if low != 0 {
            overflow = true;
        }
        if byte & 128 == 0 {
            return Ok(if overflow { u64::MAX } else { value });
        }
        shift = shift.saturating_add(7);
    }
}

pub(crate) fn cid_end(bytes: &[u8], start: usize) -> Result<usize, &'static str> {
    let mut position = start;
    let digest_length = if bytes.get(start..start + 2) == Some(&[0x12, 0x20]) {
        position += 2;
        32
    } else {
        if varint(bytes, &mut position).map_err(|_| "truncated_cid")? != 1 {
            return Err("invalid_cid_version");
        }
        varint(bytes, &mut position).map_err(|_| "truncated_cid")?;
        varint(bytes, &mut position).map_err(|_| "truncated_cid")?;
        usize::try_from(varint(bytes, &mut position).map_err(|_| "truncated_cid")?)
            .map_err(|_| "truncated_cid")?
    };
    position
        .checked_add(digest_length)
        .filter(|end| *end <= bytes.len())
        .ok_or("truncated_cid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drisl_preserves_nested_values_and_signed_integer_limits() {
        let bytes = [
            0xa2, 0x61, b'a', 0x82, 0xf6, 0x41, 0xff, 0x61, b'b', 0x3b, 0x7f, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ];
        assert_eq!(
            decode_drisl(&bytes).unwrap().to_normalized_json().unwrap(),
            json!({"a":[null,{"$bytes":"/w"}],"b":i64::MIN})
        );
    }

    #[test]
    fn drisl_rejects_noncanonical_and_incomplete_values() {
        for (bytes, condition) in [
            (&[0x18, 0][..], "non_minimal"),
            (&[0x9f][..], "indefinite_length"),
            (&[0xc0, 0][..], "invalid_tag"),
            (&[0xa1, 0, 0][..], "invalid_map_key"),
            (&[0xa2, 0x61, b'b', 0, 0x61, b'a', 0][..], "map_key_order"),
            (
                &[0xa2, 0x61, b'a', 0, 0x61, b'a', 0][..],
                "duplicate_map_key",
            ),
            (&[0xf9, 0, 0][..], "invalid_float_width"),
            (&[0x61, 0xff][..], "invalid_utf8"),
            (&[0x42, 0][..], "truncated_cbor"),
            (&[0xf6, 0xf6][..], "trailing_bytes"),
            (&[0x1c][..], "invalid_cbor_argument"),
            (&[0xfc][..], "invalid_cbor_argument"),
        ] {
            assert_eq!(decode_drisl(bytes).unwrap_err().condition, condition);
        }
    }

    #[test]
    fn drisl_accepts_finite_float64_and_rejects_special_values() {
        let mut bytes = vec![0xfb];
        bytes.extend_from_slice(&1.5f64.to_be_bytes());
        assert_eq!(decode_drisl(&bytes).unwrap(), DrislValue::Float(1.5));
        for number in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN, -0.0] {
            bytes[1..].copy_from_slice(&number.to_be_bytes());
            assert!(decode_drisl(&bytes).is_err());
        }
    }

    #[test]
    fn drisl_keeps_cid_validation_inside_the_tagged_bytes() {
        assert_eq!(
            decode_drisl(&[0xd8, 0x2a, 0x45, 0, 1, 0x55, 0, 0]).unwrap(),
            DrislValue::Link(&[1, 0x55, 0, 0])
        );
        let mut cid_v0 = vec![0xd8, 0x2a, 0x58, 35, 0, 0x12, 0x20];
        cid_v0.extend_from_slice(&[0; 32]);
        assert_eq!(
            decode_drisl(&cid_v0).unwrap(),
            DrislValue::Link(&cid_v0[5..])
        );
        for (bytes, condition) in [
            (&[0xd8, 0x2a, 0x46, 0, 1, 0x55, 0, 0, 0][..], "invalid_cid"),
            (&[0xd8, 0x2a, 0x45, 0, 1, 0x55, 0, 1][..], "truncated_cid"),
            (&[0xd8, 0x2a, 0x42, 0, 2][..], "invalid_cid_version"),
            (&[0xd8, 0x2a, 0x40][..], "invalid_cid"),
            (&[0xd8, 0x2a, 0xf6][..], "invalid_cid"),
        ] {
            let error = decode_drisl(bytes).unwrap_err();
            assert_eq!((error.condition, error.offset), (condition, Some(0)));
        }
    }

    #[test]
    fn drisl_preserves_full_cbor_integers_until_at_conversion() {
        for (token, expected) in [
            (0x1b, i128::from(u64::MAX)),
            (0x3b, -1 - i128::from(u64::MAX)),
        ] {
            let mut bytes = vec![token];
            bytes.extend_from_slice(&u64::MAX.to_be_bytes());
            let value = decode_drisl(&bytes).unwrap();
            assert_eq!(value, DrislValue::Integer(expected));
            let error = value.to_normalized_json().unwrap_err();
            assert_eq!((error.condition, error.offset), ("integer_range", None));
        }
    }

    #[test]
    fn drisl_converts_blessed_links_and_base64_bytes() {
        let mut cid = vec![1, 0x71, 0x12, 0x20];
        cid.extend_from_slice(&[0; 32]);
        assert_eq!(
            DrislValue::Link(&cid).to_normalized_json().unwrap(),
            json!({"$link":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
        );
        assert_eq!(
            DrislValue::Bytes(&[0xfb, 0xff, 0xff])
                .to_normalized_json()
                .unwrap(),
            json!({"$bytes":"+///"})
        );
        assert_eq!(
            DrislValue::Link(&[1, 0x55, 0, 0])
                .to_normalized_json()
                .unwrap_err()
                .condition,
            "cid_profile"
        );
    }

    #[test]
    fn drisl_reports_duplicate_keys_before_order_and_incomplete_token_offsets() {
        let error = decode_drisl(&[0xa3, 0x61, b'a', 0, 0x61, b'b', 0, 0x61, b'a', 0]).unwrap_err();
        assert_eq!(
            (error.condition, error.offset),
            ("duplicate_map_key", Some(7))
        );
        for (bytes, offset) in [
            (&[0x81][..], 1),
            (&[0xa1, 0x61, b'a'][..], 3),
            (&[0x1b, 0][..], 0),
            (&[0xfb, 0][..], 0),
            (&[0x62, b'a'][..], 0),
        ] {
            let error = decode_drisl(bytes).unwrap_err();
            assert_eq!(
                (error.condition, error.offset),
                ("truncated_cbor", Some(offset))
            );
        }
    }

    #[test]
    fn drisl_handles_deep_nesting_without_call_stack_overflow() {
        let truncated_arrays = vec![0x81u8; 4096];
        let error = decode_drisl(&truncated_arrays).unwrap_err();
        assert_eq!(
            (error.condition, error.offset),
            ("truncated_cbor", Some(4096))
        );

        let truncated_maps = [0xa1u8, 0x61, b'a'].repeat(2048);
        let error = decode_drisl(&truncated_maps).unwrap_err();
        assert_eq!(
            (error.condition, error.offset),
            ("truncated_cbor", Some(6144))
        );

        let truncated_tags = [0xd8u8, 0x2a].repeat(4096);
        let error = decode_drisl(&truncated_tags).unwrap_err();
        assert_eq!(
            (error.condition, error.offset),
            ("truncated_cbor", Some(8192))
        );

        let mut valid_deep = vec![0x81u8; 4096];
        valid_deep.push(0xf6);
        let decoded = decode_drisl(&valid_deep).unwrap();
        decoded.validate_at_model("drisl").unwrap();
        assert_eq!(decoded, decode_drisl(&valid_deep).unwrap());
    }
}
