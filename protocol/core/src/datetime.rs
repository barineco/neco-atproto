/// A validated wrapper for RFC 3339 datetimes used by ATProto.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Datetime(String);

impl Datetime {
    /// Creates a datetime after validating a restricted RFC 3339 shape.
    pub fn new(value: impl Into<String>) -> Result<Self, DatetimeError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            validate_datetime(&value)?;
            Ok(Self(value))
        })()
        .map_err(|condition| DatetimeError { input, condition })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Compares UTC instants without truncating fractional seconds.
    pub fn compare(&self, other: &Self) -> std::cmp::Ordering {
        let (seconds, fraction) = utc_parts(self.as_str());
        let (other_seconds, other_fraction) = utc_parts(other.as_str());
        seconds.cmp(&other_seconds).then_with(|| {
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
        let (seconds, fraction) = utc_parts(self.as_str());
        let (earlier_seconds, earlier_fraction) = utc_parts(earlier.as_str());
        let delta = (seconds - earlier_seconds) as u64;
        if delta > limit {
            return false;
        }
        if delta < limit {
            return true;
        }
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

fn validate_datetime(value: &str) -> Result<(), DatetimeCondition> {
    if !value.is_ascii() {
        return Err(DatetimeCondition::InvalidDate);
    }
    let (date, time_and_tz) = value
        .split_once('T')
        .ok_or(DatetimeCondition::MissingTimeSeparator)?;
    validate_date(date)?;

    let (time, tz) = if let Some(time) = time_and_tz.strip_suffix('Z') {
        (time, "Z")
    } else if let Some(index) = time_and_tz.rfind(['+', '-']) {
        let (time, tz) = time_and_tz.split_at(index);
        (time, tz)
    } else {
        return Err(DatetimeCondition::MissingTimeZone);
    };

    validate_time(time)?;
    if tz != "Z" {
        validate_time_zone_offset(tz)?;
    }

    let (seconds, _) = utc_parts(value);
    if seconds < 0 {
        return Err(DatetimeCondition::NegativeNormalizedTime);
    }
    if seconds >= days_before_year(10000) * 86400 {
        return Err(DatetimeCondition::NormalizedYearOutOfRange);
    }

    Ok(())
}

fn validate_date(date: &str) -> Result<(), DatetimeCondition> {
    if date.len() != 10 || &date[4..5] != "-" || &date[7..8] != "-" {
        return Err(DatetimeCondition::InvalidDate);
    }

    let year = parse_u32(&date[0..4]).ok_or(DatetimeCondition::InvalidDate)?;
    let month = parse_u32(&date[5..7]).ok_or(DatetimeCondition::InvalidDate)?;
    let day = parse_u32(&date[8..10]).ok_or(DatetimeCondition::InvalidDate)?;
    if month == 0 || month > 12 {
        return Err(DatetimeCondition::InvalidDate);
    }

    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(DatetimeCondition::InvalidDate);
    }

    Ok(())
}

fn validate_time(time: &str) -> Result<(), DatetimeCondition> {
    let (whole_seconds, fraction) = match time.split_once('.') {
        Some((whole_seconds, fraction)) => (whole_seconds, Some(fraction)),
        None => (time, None),
    };

    if let Some(fraction) = fraction {
        if fraction.is_empty() || !fraction.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(DatetimeCondition::InvalidFraction);
        }
    }

    if whole_seconds.len() != 8 || &whole_seconds[2..3] != ":" || &whole_seconds[5..6] != ":" {
        return Err(DatetimeCondition::InvalidTime);
    }

    let hour = parse_u32(&whole_seconds[0..2]).ok_or(DatetimeCondition::InvalidTime)?;
    let minute = parse_u32(&whole_seconds[3..5]).ok_or(DatetimeCondition::InvalidTime)?;
    let second = parse_u32(&whole_seconds[6..8]).ok_or(DatetimeCondition::InvalidTime)?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(DatetimeCondition::InvalidTime);
    }

    Ok(())
}

fn validate_time_zone_offset(offset: &str) -> Result<(), DatetimeCondition> {
    if offset.len() != 6 || !matches!(&offset[0..1], "+" | "-") || &offset[3..4] != ":" {
        return Err(DatetimeCondition::InvalidTimeZone);
    }

    if offset == "-00:00" {
        return Err(DatetimeCondition::NegativeOffset00);
    }

    let hour = parse_u32(&offset[1..3]).ok_or(DatetimeCondition::InvalidTimeZone)?;
    let minute = parse_u32(&offset[4..6]).ok_or(DatetimeCondition::InvalidTimeZone)?;
    if hour > 23 || minute > 59 {
        return Err(DatetimeCondition::InvalidTimeZone);
    }

    Ok(())
}

fn parse_u32(value: &str) -> Option<u32> {
    if value.chars().all(|ch| ch.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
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

fn utc_parts(value: &str) -> (i64, &str) {
    let year = value[0..4].parse::<i64>().unwrap();
    let month = value[5..7].parse::<u32>().unwrap();
    let day = value[8..10].parse::<i64>().unwrap();
    let days = days_before_year(year)
        + (1..month)
            .map(|m| i64::from(days_in_month(year as u32, m)))
            .sum::<i64>()
        + day
        - 1;
    let time = &value[11..];
    let (time, offset) = if let Some(time) = time.strip_suffix('Z') {
        (time, 0)
    } else {
        let index = time.rfind(['+', '-']).unwrap();
        let tz = &time[index..];
        let minutes = tz[1..3].parse::<i64>().unwrap() * 60 + tz[4..6].parse::<i64>().unwrap();
        (
            &time[..index],
            if tz.starts_with('+') {
                minutes * 60
            } else {
                -minutes * 60
            },
        )
    };
    let seconds = days * 86400
        + time[0..2].parse::<i64>().unwrap() * 3600
        + time[3..5].parse::<i64>().unwrap() * 60
        + time[6..8].parse::<i64>().unwrap()
        - offset;
    (
        seconds,
        time.split_once('.').map_or("", |(_, fraction)| fraction),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatetimeError {
    input: String,
    condition: DatetimeCondition,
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

impl std::error::Error for DatetimeError {}
