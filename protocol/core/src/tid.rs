const TID_ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

/// A validated wrapper for TIDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tid(String);

impl Tid {
    /// Creates a TID after validating its fixed-length sortable token.
    pub fn new(value: impl Into<String>) -> Result<Self, TidError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            if value.len() != 13 {
                return Err(TidCondition::InvalidLength);
            }
            if !value.as_bytes().iter().all(|b| TID_ALPHABET.contains(b)) {
                return Err(TidCondition::InvalidCharacter);
            }
            let first = value.as_bytes()[0];
            if !b"234567abcdefghij".contains(&first) {
                return Err(TidCondition::HighBitSet);
            }
            Ok(Self(value))
        })()
        .map_err(|condition| TidError {
            input,
            condition,
            operation: "Tid::new",
        })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Generates a strictly increasing TID from explicit clock inputs.
    pub fn next(
        previous: Option<&Self>,
        observed_micros: u64,
        clock_id: u16,
    ) -> Result<Self, TidError> {
        let input = format!(
            "previous={:?}, observed_micros={observed_micros}, clock_id={clock_id}",
            previous.map(Self::as_str)
        );
        (|| {
            if clock_id > 1023 {
                return Err(TidCondition::ClockIdOutOfRange);
            }
            if observed_micros >= 1 << 53 {
                return Err(TidCondition::TimestampOutOfRange);
            }
            let timestamp = match previous {
                Some(previous) => {
                    let raw = previous.0.bytes().fold(0u64, |raw, byte| {
                        (raw << 5) | TID_ALPHABET.iter().position(|b| *b == byte).unwrap() as u64
                    });
                    observed_micros.max((raw >> 10) + 1)
                }
                None => observed_micros,
            };
            if timestamp >= 1 << 53 {
                return Err(TidCondition::TimestampOverflow);
            }
            Ok(Self(encode_tid((timestamp << 10) | u64::from(clock_id))))
        })()
        .map_err(|condition| TidError {
            input,
            condition,
            operation: "Tid::next",
        })
    }
}

/// Errors returned while constructing [`Tid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TidCondition {
    InvalidLength,
    InvalidCharacter,
    HighBitSet,
    ClockIdOutOfRange,
    TimestampOutOfRange,
    TimestampOverflow,
}

fn encode_tid(mut raw: u64) -> String {
    let mut chars = [b'2'; 13];

    for index in (0..chars.len()).rev() {
        chars[index] = TID_ALPHABET[(raw & 0x1f) as usize];
        raw >>= 5;
    }

    String::from_utf8(chars.to_vec()).expect("TID alphabet is valid ASCII")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TidError {
    input: String,
    condition: TidCondition,
    operation: &'static str,
}

impl TidError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &TidCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        self.operation
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for TidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tid: {:?}", self.condition)
    }
}

impl std::error::Error for TidError {}
