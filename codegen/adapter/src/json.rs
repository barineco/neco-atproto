use crate::{
    failure::{AdapterFailure, Condition, Phase, Result},
    identity::child_pointer,
};
use num_bigint::BigInt;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExactJson {
    Null,
    Bool(bool),
    Integer(BigInt),
    Decimal(String),
    String(String),
    Array(Vec<ExactJson>),
    Object(Vec<(String, ExactJson)>),
}

impl serde::Serialize for ExactJson {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(v) => serializer.serialize_bool(*v),
            Self::Integer(v) => {
                let number = v
                    .to_string()
                    .parse::<serde_json::Number>()
                    .map_err(serde::ser::Error::custom)?;
                number.serialize(serializer)
            }
            Self::Decimal(v) => {
                let spelling = necoherence::exact_json::decimal_spelling(v)
                    .ok_or_else(|| serde::ser::Error::custom("invalid decimal number"))?;
                let number = spelling
                    .parse::<serde_json::Number>()
                    .map_err(serde::ser::Error::custom)?;
                number.serialize(serializer)
            }
            Self::String(v) => serializer.serialize_str(v),
            Self::Array(v) => v.serialize(serializer),
            Self::Object(v) => {
                let mut map = serializer.serialize_map(Some(v.len()))?;
                for (k, val) in v {
                    map.serialize_entry(k, val)?;
                }
                map.end()
            }
        }
    }
}

pub(crate) fn to_neco_integer(value: &BigInt) -> necoherence::Integer {
    let (sign, digits) = value.to_bytes_be();
    necoherence::Integer::from_signed_bytes_be(sign == num_bigint::Sign::Minus, &digits)
}
impl ExactJson {
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.object()?
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
    pub fn object(&self) -> Option<&[(String, Self)]> {
        if let Self::Object(v) = self {
            Some(v)
        } else {
            None
        }
    }
    pub fn array(&self) -> Option<&[Self]> {
        if let Self::Array(v) = self {
            Some(v)
        } else {
            None
        }
    }
    pub fn text(&self) -> Option<&str> {
        if let Self::String(v) = self {
            Some(v)
        } else {
            None
        }
    }
    pub fn integer(&self) -> Option<&BigInt> {
        if let Self::Integer(v) = self {
            Some(v)
        } else {
            None
        }
    }
    pub fn boolean(&self) -> Option<bool> {
        if let Self::Bool(v) = self {
            Some(*v)
        } else {
            None
        }
    }
    pub fn signature_value(&self) -> necoherence::semantic_types::JsonValue {
        use necoherence::semantic_types::JsonValue as J;
        match self {
            Self::Null => J::Null,
            Self::Bool(v) => J::Bool(*v),
            Self::Integer(v) => J::Int(to_neco_integer(v)),
            Self::Decimal(v) => J::Dec(v.clone()),
            Self::String(v) => J::Str(v.clone()),
            Self::Array(v) => J::Arr(v.iter().map(Self::signature_value).collect()),
            Self::Object(v) => J::Obj(
                v.iter()
                    .map(|(k, v)| (k.clone(), v.signature_value()))
                    .collect(),
            ),
        }
    }
}

pub fn parse(bytes: &[u8]) -> Result<ExactJson> {
    let mut parser = Parser { bytes, offset: 0 };
    let value = parser.value("", 0)?;
    parser.whitespace();
    if parser.offset != bytes.len() {
        return Err(parser.failure("", Condition::JsonSyntax, "trailing input"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }
    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.offset += 1;
        }
    }
    fn failure(&self, path: &str, condition: Condition, detail: &str) -> AdapterFailure {
        let prefix = match self.bytes.get(..self.offset) {
            Some(prefix) => prefix,
            None => self.bytes,
        };
        let line = 1 + prefix.iter().filter(|&&b| b == b'\n').count();
        let column = 1 + prefix.iter().rev().take_while(|&&b| b != b'\n').count();
        AdapterFailure::new(
            Phase::Json,
            path,
            condition,
            format!(
                "{detail}; byte {}, line {line}, column {column}",
                self.offset
            ),
        )
    }
    fn take(&mut self, byte: u8, path: &str) -> Result<()> {
        if self.peek() != Some(byte) {
            return Err(self.failure(path, Condition::JsonSyntax, "unexpected token"));
        }
        self.offset += 1;
        Ok(())
    }
    fn string(&mut self, path: &str) -> Result<String> {
        let start = self.offset;
        self.take(b'"', path)?;
        loop {
            match self.peek() {
                None => {
                    return Err(self.failure(path, Condition::JsonSyntax, "unterminated string"))
                }
                Some(b'"') => {
                    self.offset += 1;
                    break;
                }
                Some(b'\\') => {
                    self.offset += 1;
                    if self.peek().is_some() {
                        self.offset += 1;
                    }
                }
                Some(_) => self.offset += 1,
            }
        }
        let Some(token) = self.bytes.get(start..self.offset) else {
            return Err(self.failure(path, Condition::JsonSyntax, "unterminated string"));
        };
        match serde_json::from_slice(token) {
            Ok(value) => Ok(value),
            Err(error) => {
                let mut line = 1;
                let mut line_start = 0;
                for (index, &byte) in token.iter().enumerate() {
                    if line == error.line() {
                        break;
                    }
                    if byte == b'\n' {
                        line += 1;
                        line_start = index + 1;
                    }
                }
                self.offset =
                    start + (line_start + error.column().saturating_sub(1)).min(token.len());
                Err(self.failure(path, Condition::JsonSyntax, &error.to_string()))
            }
        }
    }
    fn number(&mut self, path: &str) -> Result<ExactJson> {
        let start = self.offset;
        if self.peek() == Some(b'-') {
            self.offset += 1;
        }
        match self.peek() {
            Some(b'0') => self.offset += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.offset += 1;
                }
            }
            _ => {
                return Err(self.failure(
                    path,
                    Condition::JsonSyntax,
                    "number requires integer part",
                ))
            }
        }
        let mut decimal = false;
        if self.peek() == Some(b'.') {
            decimal = true;
            self.offset += 1;
            let digits = self.offset;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.offset += 1;
            }
            if digits == self.offset {
                return Err(self.failure(path, Condition::JsonSyntax, "fraction requires digits"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            decimal = true;
            self.offset += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.offset += 1;
            }
            let digits = self.offset;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.offset += 1;
            }
            if digits == self.offset {
                return Err(self.failure(path, Condition::JsonSyntax, "exponent requires digits"));
            }
        }
        if !matches!(
            self.peek(),
            None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}')
        ) {
            return Err(self.failure(path, Condition::JsonSyntax, "invalid number continuation"));
        }
        let Some(number_bytes) = self.bytes.get(start..self.offset) else {
            return Err(self.failure(path, Condition::JsonSyntax, "invalid number continuation"));
        };
        let text = std::str::from_utf8(number_bytes).map_err(|e| {
            self.failure(path, Condition::JsonSyntax, &e.to_string())
                .with_source(e)
        })?;
        if decimal {
            return Ok(ExactJson::Decimal(text.to_owned()));
        }
        let number: BigInt = text.parse().map_err(|e| {
            self.failure(path, Condition::JsonSyntax, &format!("{e}"))
                .with_source(e)
        })?;
        if number < BigInt::from(i64::MIN) || number > BigInt::from(i64::MAX) {
            return Err(self.failure(
                path,
                Condition::NumberDomain,
                "integer outside signed 64-bit domain",
            ));
        }
        Ok(ExactJson::Integer(number))
    }
    fn value(&mut self, path: &str, depth: usize) -> Result<ExactJson> {
        self.whitespace();
        if depth > 256 {
            return Err(self.failure(path, Condition::DepthLimit, "JSON nesting exceeds 256"));
        }
        match self.peek() {
            Some(b'"') => self.string(path).map(ExactJson::String),
            Some(b'-' | b'0'..=b'9') => self.number(path),
            Some(b'[') => {
                self.offset += 1;
                self.whitespace();
                let mut values = Vec::new();
                if self.peek() != Some(b']') {
                    loop {
                        values.push(
                            self.value(&child_pointer(path, &values.len().to_string()), depth + 1)?,
                        );
                        self.whitespace();
                        if self.peek() != Some(b',') {
                            break;
                        }
                        self.offset += 1;
                    }
                }
                self.take(b']', path)?;
                Ok(ExactJson::Array(values))
            }
            Some(b'{') => {
                self.offset += 1;
                self.whitespace();
                let mut members = Vec::new();
                let mut seen = BTreeSet::new();
                if self.peek() != Some(b'}') {
                    loop {
                        self.whitespace();
                        let key = self.string(path)?;
                        let pointer = child_pointer(path, &key);
                        if !seen.insert(key.clone()) {
                            return Err(self.failure(
                                &pointer,
                                Condition::DuplicateKey,
                                "duplicate object key",
                            ));
                        }
                        self.whitespace();
                        self.take(b':', &pointer)?;
                        let value = self.value(&pointer, depth + 1)?;
                        members.push((key, value));
                        self.whitespace();
                        if self.peek() != Some(b',') {
                            break;
                        }
                        self.offset += 1;
                    }
                }
                self.take(b'}', path)?;
                Ok(ExactJson::Object(members))
            }
            Some(_) => {
                for (token, value) in [
                    (b"true".as_slice(), ExactJson::Bool(true)),
                    (b"false".as_slice(), ExactJson::Bool(false)),
                    (b"null".as_slice(), ExactJson::Null),
                ] {
                    if self.bytes.get(self.offset..self.offset + token.len()) == Some(token) {
                        self.offset += token.len();
                        if !matches!(
                            self.peek(),
                            None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}')
                        ) {
                            return Err(self.failure(
                                path,
                                Condition::JsonSyntax,
                                "invalid literal continuation",
                            ));
                        }
                        return Ok(value);
                    }
                }
                Err(self.failure(path, Condition::JsonSyntax, "expected JSON value"))
            }
            None => Err(self.failure(path, Condition::JsonSyntax, "expected JSON value")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Parser;
    use crate::failure::Condition;
    use std::error::Error;

    #[test]
    fn json_value_failure_names_condition() {
        let mut parser = Parser {
            bytes: b"x",
            offset: 0,
        };
        let error = parser.take(b'{', "").unwrap_err();
        assert!(error.source().is_none());
        assert_eq!(error.condition, Condition::JsonSyntax);
    }
}
