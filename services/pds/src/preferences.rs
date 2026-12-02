use std::collections::HashMap;

use neco_atproto_core::Did;
use neco_atproto_server_core::context::PdsContextError;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use necoherence::exact_json::JsonValue;

use crate::repository_store::RepositoryStore;

pub(crate) enum PreferenceStore {
    Memory(HashMap<String, Vec<JsonValue>>),
    File(RepositoryStore),
}

fn internal(message: &'static str) -> PdsContextError {
    PdsContextError::Internal(ServerFailure::new(message))
}

fn in_namespace(value: &JsonValue) -> bool {
    value
        .get("$type")
        .and_then(JsonValue::as_str)
        .is_some_and(|name| name == "app.bsky" || name.starts_with("app.bsky."))
}

impl PreferenceStore {
    pub(crate) fn new(repository: Option<RepositoryStore>) -> Self {
        match repository {
            Some(repository) => Self::File(repository),
            None => Self::Memory(HashMap::new()),
        }
    }

    fn load(&self, did: &Did) -> Result<Vec<JsonValue>, PdsContextError> {
        match self {
            Self::Memory(accounts) => Ok(accounts.get(did.as_str()).cloned().unwrap_or_default()),
            Self::File(repository) => {
                let persistent = repository.persistent().map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("preferences state lock failed").with_source(cause),
                    )
                })?;
                let Some(bytes) = persistent.state().account_preferences.get(did.as_str()) else {
                    return Ok(Vec::new());
                };
                let value: JsonValue =
                    crate::contracts::parse_exact_json_bytes(bytes).map_err(|cause| {
                        PdsContextError::Internal(
                            ServerFailure::new("preferences decoding failed").with_source(cause),
                        )
                    })?;
                value
                    .get("preferences")
                    .and_then(JsonValue::as_array)
                    .map(<[JsonValue]>::to_vec)
                    .ok_or_else(|| internal("stored preferences must be an array"))
            }
        }
    }

    pub(crate) fn put(&mut self, did: &Did, preferences: JsonValue) -> Result<(), PdsContextError> {
        let values = preferences.as_array().ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new("preferences must be an array"))
        })?;
        for value in values {
            if value.get("$type").and_then(JsonValue::as_str).is_none() {
                return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                    "Preference is missing a $type",
                )));
            }
            if !in_namespace(value) {
                return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                    "Some preferences are not in the app.bsky namespace",
                )));
            }
        }
        let mut next = self.load(did)?;
        next.retain(|value| !in_namespace(value));
        next.extend(
            values
                .iter()
                .filter(|value| {
                    value.get("$type").and_then(JsonValue::as_str)
                        != Some("app.bsky.actor.defs#declaredAgePref")
                })
                .cloned(),
        );
        match self {
            Self::Memory(accounts) => {
                accounts.insert(did.as_str().to_owned(), next);
                Ok(())
            }
            Self::File(repository) => {
                let bytes = serde_json::to_vec(&JsonValue::Obj(vec![(
                    "preferences".into(),
                    JsonValue::Arr(next),
                )]))
                .map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("preferences encoding failed").with_source(cause),
                    )
                })?;
                let mut persistent = repository.persistent().map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("preferences state lock failed").with_source(cause),
                    )
                })?;
                let mut state = persistent.state().clone();
                state
                    .account_preferences
                    .insert(did.as_str().to_owned(), bytes);
                persistent.replace(state).map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("preferences persistence failed").with_source(cause),
                    )
                })
            }
        }
    }

    pub(crate) fn get(&self, did: &Did) -> Result<JsonValue, PdsContextError> {
        let mut values: Vec<_> = self.load(did)?.into_iter().filter(in_namespace).collect();
        let birth_date = values
            .iter()
            .find(|value| {
                value.get("$type").and_then(JsonValue::as_str)
                    == Some("app.bsky.actor.defs#personalDetailsPref")
            })
            .and_then(|value| value.get("birthDate"))
            .and_then(JsonValue::as_str);
        if let Some(birth_date) = birth_date.filter(|date| !date.is_empty()) {
            let today = neco_atproto_sync::producer::sequence_time().map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new("preferences age clock failed").with_source(cause),
                )
            })?;
            let age = calendar_date(birth_date)
                .zip(calendar_date(&today))
                .map(|(birth, today)| {
                    today.0 - birth.0 - i32::from((today.1, today.2) < (birth.1, birth.2))
                });
            values.push(JsonValue::Obj(vec![
                (
                    "$type".into(),
                    JsonValue::Str("app.bsky.actor.defs#declaredAgePref".into()),
                ),
                (
                    "isOverAge13".into(),
                    JsonValue::Bool(age.is_some_and(|age| age >= 13)),
                ),
                (
                    "isOverAge16".into(),
                    JsonValue::Bool(age.is_some_and(|age| age >= 16)),
                ),
                (
                    "isOverAge18".into(),
                    JsonValue::Bool(age.is_some_and(|age| age >= 18)),
                ),
            ]));
        }
        Ok(JsonValue::Obj(vec![(
            "preferences".into(),
            JsonValue::Arr(values),
        )]))
    }
}

fn calendar_date(value: &str) -> Option<(i32, u32, u32)> {
    neco_atproto_core::Datetime::new(value).ok()?;
    let mut year: i32 = value.get(..4)?.parse().ok()?;
    let mut month: u32 = value.get(5..7)?.parse().ok()?;
    let mut day: u32 = value.get(8..10)?.parse().ok()?;
    let hour: i32 = value.get(11..13)?.parse().ok()?;
    let minute: i32 = value.get(14..16)?.parse().ok()?;
    let zone = value.get(19..)?.find(['+', '-']).map(|index| index + 19);
    let offset = match zone {
        Some(index) => {
            let hours: i32 = value.get(index + 1..index + 3)?.parse().ok()?;
            let minutes: i32 = value.get(index + 4..index + 6)?.parse().ok()?;
            (hours * 60 + minutes)
                * if value.as_bytes()[index] == b'+' {
                    1
                } else {
                    -1
                }
        }
        None => 0,
    };
    let utc_minutes = hour * 60 + minute - offset;
    if utc_minutes < 0 {
        if day > 1 {
            day -= 1;
        } else {
            if month == 1 {
                year -= 1;
                month = 12;
            } else {
                month -= 1;
            }
            day = days_in_month(year, month);
        }
    } else if utc_minutes >= 1440 {
        if day < days_in_month(year, month) {
            day += 1;
        } else {
            day = 1;
            if month == 12 {
                year += 1;
                month = 1;
            } else {
                month += 1;
            }
        }
    }
    Some((year, month, day))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}
