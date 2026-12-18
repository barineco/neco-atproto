/// A validated wrapper for RFC 3339 datetimes used by ATProto.
#[derive(Debug, Clone)]
pub struct Datetime {
    raw: String,
    utc_seconds: i64,
    fraction: String,
}

impl PartialEq for Datetime {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for Datetime {}

impl std::hash::Hash for Datetime {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl Datetime {
    /// Creates a datetime after validating a restricted RFC 3339 shape.
    pub fn new(value: impl Into<String>) -> Result<Self, DatetimeError> {
        let value = value.into();
        let input = value.clone();
        match validate_datetime(&value) {
            Ok((utc_seconds, fraction)) => Ok(Self {
                raw: value,
                utc_seconds,
                fraction,
            }),
            Err(failure) => Err(DatetimeError {
                input,
                condition: failure.condition,
                source: failure.source,
            }),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Compares UTC instants without truncating fractional seconds.
    pub fn compare(&self, other: &Self) -> std::cmp::Ordering {
        let fraction = self.fraction.as_str();
        let other_fraction = other.fraction.as_str();
        self.utc_seconds.cmp(&other.utc_seconds).then_with(|| {
            let len = fraction.len().max(other_fraction.len());
            fraction
                .bytes()
                .chain(std::iter::repeat(b'0'))
                .take(len)
                .cmp(
                    other_fraction
                        .bytes()
                        .chain(std::iter::repeat(b'0'))
                        .take(len),
                )
        })
    }

    /// Tests an inclusive supplied duration using exact fractional seconds.
    pub fn within_seconds_after(&self, earlier: &Self, limit: u64) -> bool {
        if self.compare(earlier) == std::cmp::Ordering::Less {
            return false;
        }
        let delta = (self.utc_seconds - earlier.utc_seconds) as u64;
        if delta > limit {
            return false;
        }
        if delta < limit {
            return true;
        }
        let fraction = self.fraction.as_str();
        let earlier_fraction = earlier.fraction.as_str();
        let len = fraction.len().max(earlier_fraction.len());
        fraction
            .bytes()
            .chain(std::iter::repeat(b'0'))
            .take(len)
            .cmp(
                earlier_fraction
                    .bytes()
                    .chain(std::iter::repeat(b'0'))
                    .take(len),
            )
            != std::cmp::Ordering::Greater
    }
}

/// Errors returned while constructing [`Datetime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatetimeCondition {
    MissingTimeSeparator,
    MissingTimeZone,
    InvalidDate,
    InvalidTime,
    InvalidFraction,
    InvalidTimeZone,
    NegativeOffset00,
    NegativeNormalizedTime,
    NormalizedYearOutOfRange,
}

struct DatetimeFailure {
    condition: DatetimeCondition,
    source: Option<std::num::ParseIntError>,
}

impl DatetimeFailure {
    fn new(condition: DatetimeCondition) -> Self {
        Self {
            condition,
            source: None,
        }
    }
}

fn validate_datetime(value: &str) -> Result<(i64, String), DatetimeFailure> {
    if !value.is_ascii() {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidDate));
    }
    let (date, time_and_tz) = value
        .split_once('T')
        .ok_or_else(|| DatetimeFailure::new(DatetimeCondition::MissingTimeSeparator))?;
    let (year, month, day) = validate_date(date)?;

    let (time, tz) = if let Some(time) = time_and_tz.strip_suffix('Z') {
        (time, "Z")
    } else if let Some(index) = time_and_tz.rfind(['+', '-']) {
        let Some(time) = time_and_tz.get(..index) else {
            return Err(DatetimeFailure::new(DatetimeCondition::InvalidTimeZone));
        };
        let Some(tz) = time_and_tz.get(index..) else {
            return Err(DatetimeFailure::new(DatetimeCondition::InvalidTimeZone));
        };
        (time, tz)
    } else {
        return Err(DatetimeFailure::new(DatetimeCondition::MissingTimeZone));
    };

    let (hour, minute, second, fraction) = validate_time(time)?;
    let offset = if tz == "Z" {
        0
    } else {
        validate_time_zone_offset(tz)?
    };

    let days = days_before_year(i64::from(year))
        + (1..month)
            .map(|m| i64::from(days_in_month(year, m)))
            .sum::<i64>()
        + i64::from(day)
        - 1;
    let seconds =
        days * 86400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second) - offset;

    if seconds < 0 {
        return Err(DatetimeFailure::new(
            DatetimeCondition::NegativeNormalizedTime,
        ));
    }
    if seconds >= days_before_year(10000) * 86400 {
        return Err(DatetimeFailure::new(
            DatetimeCondition::NormalizedYearOutOfRange,
        ));
    }

    Ok((seconds, fraction.to_owned()))
}

fn validate_date(date: &str) -> Result<(u32, u32, u32), DatetimeFailure> {
    if date.len() != 10 || date.get(4..5) != Some("-") || date.get(7..8) != Some("-") {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidDate));
    }

    let year = parse_slice_u32(date, 0..4, DatetimeCondition::InvalidDate)?;
    let month = parse_slice_u32(date, 5..7, DatetimeCondition::InvalidDate)?;
    let day = parse_slice_u32(date, 8..10, DatetimeCondition::InvalidDate)?;
    if month == 0 || month > 12 {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidDate));
    }

    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidDate));
    }

    Ok((year, month, day))
}

fn validate_time(time: &str) -> Result<(u32, u32, u32, &str), DatetimeFailure> {
    let (whole_seconds, fraction) = match time.split_once('.') {
        Some((whole_seconds, fraction)) => (whole_seconds, Some(fraction)),
        None => (time, None),
    };

    let fraction = match fraction {
        Some(fraction) => {
            if fraction.is_empty() || !fraction.chars().all(|ch| ch.is_ascii_digit()) {
                return Err(DatetimeFailure::new(DatetimeCondition::InvalidFraction));
            }
            fraction
        }
        None => "",
    };

    if whole_seconds.len() != 8
        || whole_seconds.get(2..3) != Some(":")
        || whole_seconds.get(5..6) != Some(":")
    {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidTime));
    }

    let hour = parse_slice_u32(whole_seconds, 0..2, DatetimeCondition::InvalidTime)?;
    let minute = parse_slice_u32(whole_seconds, 3..5, DatetimeCondition::InvalidTime)?;
    let second = parse_slice_u32(whole_seconds, 6..8, DatetimeCondition::InvalidTime)?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidTime));
    }

    Ok((hour, minute, second, fraction))
}

fn validate_time_zone_offset(offset: &str) -> Result<i64, DatetimeFailure> {
    if offset.len() != 6
        || !matches!(offset.get(0..1), Some("+" | "-"))
        || offset.get(3..4) != Some(":")
    {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidTimeZone));
    }

    if offset == "-00:00" {
        return Err(DatetimeFailure::new(DatetimeCondition::NegativeOffset00));
    }

    let hour = parse_slice_u32(offset, 1..3, DatetimeCondition::InvalidTimeZone)?;
    let minute = parse_slice_u32(offset, 4..6, DatetimeCondition::InvalidTimeZone)?;
    if hour > 23 || minute > 59 {
        return Err(DatetimeFailure::new(DatetimeCondition::InvalidTimeZone));
    }

    let minutes = i64::from(hour) * 60 + i64::from(minute);
    if offset.starts_with('+') {
        Ok(minutes * 60)
    } else {
        Ok(-minutes * 60)
    }
}

fn parse_slice_u32(
    value: &str,
    range: std::ops::Range<usize>,
    condition: DatetimeCondition,
) -> Result<u32, DatetimeFailure> {
    let Some(slice) = value.get(range) else {
        return Err(DatetimeFailure::new(condition));
    };
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DatetimeFailure::new(condition));
    }
    slice.parse::<u32>().map_err(|source| DatetimeFailure {
        condition,
        source: Some(source),
    })
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_before_year(year: i64) -> i64 {
    365 * year + (year + 3) / 4 - (year + 99) / 100 + (year + 399) / 400
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatetimeError {
    input: String,
    condition: DatetimeCondition,
    source: Option<std::num::ParseIntError>,
}

impl DatetimeError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &DatetimeCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "Datetime::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for DatetimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Datetime: {:?}", self.condition)
    }
}

impl std::error::Error for DatetimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}
