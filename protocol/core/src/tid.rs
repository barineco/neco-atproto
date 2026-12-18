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
            let Some(&first) = value.as_bytes().first() else {
                return Err(TidCondition::InvalidLength);
            };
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
                    let raw = previous.0.bytes().try_fold(0u64, |raw, byte| {
                        let digit = TID_ALPHABET
                            .iter()
                            .position(|b| *b == byte)
                            .ok_or(TidCondition::InvalidCharacter)?;
                        Ok((raw << 5) | digit as u64)
                    })?;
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

fn encode_tid_char(index: u64) -> char {
    match index & 0x1f {
        0 => '2',
        1 => '3',
        2 => '4',
        3 => '5',
        4 => '6',
        5 => '7',
        6 => 'a',
        7 => 'b',
        8 => 'c',
        9 => 'd',
        10 => 'e',
        11 => 'f',
        12 => 'g',
        13 => 'h',
        14 => 'i',
        15 => 'j',
        16 => 'k',
        17 => 'l',
        18 => 'm',
        19 => 'n',
        20 => 'o',
        21 => 'p',
        22 => 'q',
        23 => 'r',
        24 => 's',
        25 => 't',
        26 => 'u',
        27 => 'v',
        28 => 'w',
        29 => 'x',
        30 => 'y',
        _ => 'z',
    }
}

fn encode_tid(mut raw: u64) -> String {
    let mut chars = ['2'; 13];

    for slot in chars.iter_mut().rev() {
        *slot = encode_tid_char(raw);
        raw >>= 5;
    }

    chars.into_iter().collect()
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
