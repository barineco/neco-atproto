use neco_atproto_core::Did;
use neco_atproto_server_core::context::PdsContextError;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use necoherence::exact_json::JsonValue;

use crate::persistent_state::PersistenceFailure;
use crate::storage_ports::TABLE_ACCOUNT_PREFERENCES;
use crate::store_adapter::PdsStoreAdapter;
use crate::write_transaction::session::decide_put_preferences;
use crate::write_transaction::{Operation, TransactionTarget, TransactionView};

pub(crate) fn in_namespace(value: &JsonValue) -> bool {
    value
        .get("$type")
        .and_then(JsonValue::as_str)
        .is_some_and(|name| name == "app.bsky" || name.starts_with("app.bsky."))
}

pub(crate) fn is_declared_age_pref(value: &JsonValue) -> bool {
    value.get("$type").and_then(JsonValue::as_str) == Some("app.bsky.actor.defs#declaredAgePref")
}

pub(crate) fn load_from_view(
    view: &TransactionView<'_>,
    did: &str,
) -> Result<Vec<JsonValue>, PersistenceFailure> {
    let Some(bytes) = view.get_kv(TABLE_ACCOUNT_PREFERENCES, did)? else {
        return Ok(Vec::new());
    };
    let value: JsonValue = crate::contracts::parse_exact_json_bytes(&bytes)
        .map_err(|err| PersistenceFailure::decode_with_source("decode preferences", did, err))?;
    value
        .get("preferences")
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::to_vec)
        .ok_or_else(|| {
            PersistenceFailure::decode(
                "decode preferences",
                did,
                "stored preferences must be an array",
            )
        })
}

fn load(store: &PdsStoreAdapter, did: &Did) -> Result<Vec<JsonValue>, PdsContextError> {
    store
        .read(|view| load_from_view(view, did.as_str()))
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("load", "preferences state lock failed").with_source(cause),
            )
        })?
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("load", "preferences loading failed").with_source(cause),
            )
        })
}

pub(crate) fn put(
    store: &PdsStoreAdapter,
    did: &Did,
    preferences: JsonValue,
) -> Result<(), PdsContextError> {
    let values = preferences.as_array().ok_or_else(|| {
        PdsContextError::InvalidRequest(ServerFailure::new("put", "preferences must be an array"))
    })?;
    for value in values {
        if value.get("$type").and_then(JsonValue::as_str).is_none() {
            return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                "put",
                "Preference is missing a $type",
            )));
        }
        if !in_namespace(value) {
            return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                "put",
                "Some preferences are not in the app.bsky namespace",
            )));
        }
    }
    store
        .transact(
            Operation::Preferences,
            TransactionTarget::Account(did.clone()),
            |view| decide_put_preferences(view, did.as_str(), values),
        )
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("put", "preferences persistence failed").with_source(cause),
            )
        })?;
    Ok(())
}

pub(crate) fn get(store: &PdsStoreAdapter, did: &Did) -> Result<JsonValue, PdsContextError> {
    let mut values: Vec<_> = load(store, did)?.into_iter().filter(in_namespace).collect();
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
                ServerFailure::new("get", "preferences age clock failed").with_source(cause),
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
            let sign = if value.as_bytes().get(index).copied() == Some(b'+') {
                1
            } else {
                -1
            };
            (hours * 60 + minutes) * sign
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
