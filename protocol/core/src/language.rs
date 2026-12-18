/// A well-formed RFC 5646 language tag, without registry validation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Language(String);

impl Language {
    pub fn new(value: impl Into<String>) -> Result<Self, LanguageError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            if value.is_empty() {
                return Err(LanguageCondition::EmptyPrimarySubtag);
            }
            if value.split('-').any(str::is_empty) {
                return Err(LanguageCondition::EmptySubtag);
            }
            if !well_formed(&value) {
                return Err(LanguageCondition::InvalidSubtag);
            }
            Ok(Self(value))
        })()
        .map_err(|condition| LanguageError { input, condition })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanguageCondition {
    EmptyPrimarySubtag,
    InvalidPrimarySubtag,
    EmptySubtag,
    InvalidSubtag,
}

fn well_formed(value: &str) -> bool {
    const GRANDFATHERED: &[&str] = &[
        "en-gb-oed",
        "i-ami",
        "i-bnn",
        "i-default",
        "i-enochian",
        "i-hak",
        "i-klingon",
        "i-lux",
        "i-mingo",
        "i-navajo",
        "i-pwn",
        "i-tao",
        "i-tay",
        "i-tsu",
        "sgn-be-fr",
        "sgn-be-nl",
        "sgn-ch-de",
        "art-lojban",
        "cel-gaulish",
        "no-bok",
        "no-nyn",
        "zh-guoyu",
        "zh-hakka",
        "zh-min",
        "zh-min-nan",
        "zh-xiang",
    ];
    let lower = value.to_ascii_lowercase();
    if GRANDFATHERED.contains(&lower.as_str()) {
        return true;
    }
    let parts: Vec<&str> = lower.split('-').collect();
    let alpha = |s: &str| s.bytes().all(|b| b.is_ascii_alphabetic());
    let alnum = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric());
    if parts
        .iter()
        .any(|s| s.is_empty() || s.len() > 8 || !alnum(s))
    {
        return false;
    }
    let Some(&primary) = parts.first() else {
        return false;
    };
    if primary == "x" {
        return parts.len() > 1;
    }
    if !(2..=8).contains(&primary.len()) || !alpha(primary) {
        return false;
    }
    let mut i = 1;
    if primary.len() <= 3 {
        for _ in 0..3 {
            if parts.get(i).is_some_and(|s| s.len() == 3 && alpha(s)) {
                i += 1;
            } else {
                break;
            }
        }
    }
    if parts.get(i).is_some_and(|s| s.len() == 4 && alpha(s)) {
        i += 1;
    }
    if parts.get(i).is_some_and(|s| {
        (s.len() == 2 && alpha(s)) || (s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
    }) {
        i += 1;
    }
    let mut variants = std::collections::HashSet::new();
    while let Some(&part) = parts.get(i).filter(|s| {
        (5..=8).contains(&s.len())
            || (s.len() == 4 && s.as_bytes().first().is_some_and(u8::is_ascii_digit))
    }) {
        if !variants.insert(part) {
            return false;
        }
        i += 1;
    }
    let mut singletons = std::collections::HashSet::new();
    while let Some(&part) = parts.get(i).filter(|s| s.len() == 1 && **s != "x") {
        if !singletons.insert(part) {
            return false;
        }
        i += 1;
        let start = i;
        while parts.get(i).is_some_and(|s| (2..=8).contains(&s.len())) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if parts.get(i) == Some(&"x") {
        return i + 1 < parts.len();
    }
    i == parts.len()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageError {
    input: String,
    condition: LanguageCondition,
}

impl LanguageError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &LanguageCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "Language::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for LanguageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Language: {:?}", self.condition)
    }
}

impl std::error::Error for LanguageError {}
