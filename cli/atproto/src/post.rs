use crate::{
    config, environment,
    failure::{CliFailure, SessionFailure},
    session_context::with_session_context,
    session_store::FileSessionStore,
};
use neco_atproto::{lexicon, sdk, Client, RouteRole};
use neco_atproto_cli_interaction::{confirm_yn, Confirmation, InputFailure, ReplContext};
use necoherence::exact_json::JsonValue;
use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn execute(text: &str, yes: bool) -> Result<String, CliFailure> {
    execute_with_confirm(text, yes, confirm_yn)
}

pub fn execute_in_repl(
    text: &str,
    yes: bool,
    repl: &mut ReplContext,
) -> Result<String, CliFailure> {
    execute_with_confirm(text, yes, |prompt| repl.confirm_yn(prompt))
}

fn execute_with_confirm(
    text: &str,
    yes: bool,
    mut confirm: impl FnMut(&str) -> Result<Confirmation, InputFailure>,
) -> Result<String, CliFailure> {
    let mut store = FileSessionStore::from_environment()?;
    let network = environment::configured()?.1;
    let _record = store
        .active_session("post", network)
        .map_err(CliFailure::Session)?;
    if !yes && config::confirm_post()? {
        let _ = writeln!(io::stderr().lock(), "Post text:\n  {text}");
        match confirm("Publish this post? [y/N]: ")
            .map_err(|failure| CliFailure::Session(SessionFailure::Input(failure)))?
        {
            Confirmation::Confirmed => {}
            Confirmation::Interrupted => {
                return Err(CliFailure::Cancelled("post cancelled by Ctrl-C".into()));
            }
            Confirmation::Cancelled | Confirmation::EndOfInput => {
                return Err(CliFailure::Cancelled("post cancelled".into()));
            }
        }
    }
    with_session_context(
        &mut store,
        "post",
        network,
        RouteRole::PdsRepository,
        |context, did| {
            let response = sdk::create_record(
                &Client::new().map_err(CliFailure::Sdk)?,
                context,
                lexicon::com_atproto_repo_createRecord__defs_main_input_schema {
                    collection: "app.bsky.feed.post".into(),
                    record: record(text, SystemTime::now()),
                    repo: did.to_owned(),
                    rkey: None,
                    swapCommit: None,
                    validate: None,
                    extras: vec![],
                },
            )
            .map_err(CliFailure::Sdk)?
            .output;
            Ok(format!(
                "posted uri={} cid={}\n",
                response.uri, response.cid
            ))
        },
    )
}

fn record(text: &str, time: SystemTime) -> JsonValue {
    JsonValue::Obj(vec![
        ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
        ("text".into(), JsonValue::Str(text.to_owned())),
        ("createdAt".into(), JsonValue::Str(created_at(time))),
    ])
}

fn created_at(time: SystemTime) -> String {
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::from(duration.as_secs()),
        Err(failure) => {
            let duration = failure.duration();
            -i128::from(duration.as_secs()) - i128::from(duration.subsec_nanos() != 0)
        }
    };
    let days = seconds.div_euclid(86400) + 719468;
    let era = days.div_euclid(146097);
    let day_of_era = days - era * 146097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = march_month + if march_month < 10 { 3 } else { -9 };
    let year = year + i128::from(month <= 2);
    let day_seconds = seconds.rem_euclid(86400);
    let hour = day_seconds / 3600;
    let minute = day_seconds % 3600 / 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn record_preserves_text_and_declares_post_type_and_utc_timestamp() {
        let text = "投稿 \"quoted\"\ntext";
        let value = record(text, UNIX_EPOCH + Duration::from_secs(1772323200));
        let JsonValue::Obj(ref members) = value else {
            panic!("expected record object")
        };
        assert_eq!(members.len(), 3);
        assert_eq!(
            members[0],
            ("$type".into(), JsonValue::Str("app.bsky.feed.post".into()))
        );
        assert_eq!(members[1], ("text".into(), JsonValue::Str(text.into())));
        assert_eq!(
            members[2],
            (
                "createdAt".into(),
                JsonValue::Str("2026-03-01T00:00:00Z".into())
            )
        );
    }

    #[test]
    fn utc_timestamp_handles_epoch_leap_days_and_year_rollover() {
        for (seconds, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (951782400, "2000-02-29T00:00:00Z"),
            (1709251199, "2024-02-29T23:59:59Z"),
            (1735689600, "2025-01-01T00:00:00Z"),
            (4107542400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(
                created_at(UNIX_EPOCH + Duration::from_secs(seconds)),
                expected
            );
        }
        assert_eq!(
            created_at(UNIX_EPOCH - Duration::from_nanos(1)),
            "1969-12-31T23:59:59Z"
        );
    }
}
