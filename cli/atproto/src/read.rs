use crate::{
    environment, failure::CliFailure, session_context::with_session_context,
    session_store::FileSessionStore,
};
use neco_atproto::{lexicon, sdk, Client, RouteRole};
use necoherence::exact_json::JsonValue;
use serde_json::Value;
use std::fmt::Write as _;

#[derive(Debug, PartialEq, Eq)]
pub enum ReadInvocation {
    Profile {
        actor: Option<String>,
        json: bool,
    },
    Timeline {
        limit: Option<u8>,
        cursor: Option<String>,
        json: bool,
    },
    Thread {
        uri: String,
        depth: Option<u16>,
        json: bool,
    },
    Notifications {
        limit: Option<u8>,
        cursor: Option<String>,
        json: bool,
    },
}

pub fn execute(invocation: ReadInvocation) -> Result<String, CliFailure> {
    let (command, json) = match &invocation {
        ReadInvocation::Profile { json, .. } => ("profile", *json),
        ReadInvocation::Timeline { json, .. } => ("timeline", *json),
        ReadInvocation::Thread { json, .. } => ("thread", *json),
        ReadInvocation::Notifications { json, .. } => ("notifications", *json),
    };
    let mut store = FileSessionStore::from_environment()?;
    let network = environment::configured()?.1;
    with_session_context(
        &mut store,
        command,
        network,
        RouteRole::PdsAccountGateway,
        |context, did| {
            let client = Client::new()?;
            let response =
                match &invocation {
                    ReadInvocation::Profile { actor, .. } => {
                        sdk::get_profile(
                            &client,
                            context,
                            lexicon::app_bsky_actor_getProfile__defs_main_parameters {
                                actor: Some(JsonValue::Str(
                                    actor.clone().unwrap_or_else(|| did.to_owned()),
                                )),
                                extras: vec![],
                            },
                        )?
                        .http
                    }
                    ReadInvocation::Timeline { limit, cursor, .. } => {
                        sdk::get_timeline(
                            &client,
                            context,
                            lexicon::app_bsky_feed_getTimeline__defs_main_parameters {
                                algorithm: None,
                                cursor: cursor.clone().map(JsonValue::Str),
                                limit: limit.map(|value| JsonValue::Num(value.into())),
                                extras: vec![],
                            },
                        )?
                        .http
                    }
                    ReadInvocation::Thread { uri, depth, .. } => {
                        sdk::get_post_thread(
                            &client,
                            context,
                            lexicon::app_bsky_feed_getPostThread__defs_main_parameters {
                                uri: Some(JsonValue::Str(uri.clone())),
                                depth: depth.map(|value| JsonValue::Num(value.into())),
                                parentHeight: None,
                                extras: vec![],
                            },
                        )?
                        .http
                    }
                    ReadInvocation::Notifications { limit, cursor, .. } => sdk::list_notifications(
                        &client,
                        context,
                        lexicon::app_bsky_notification_listNotifications__defs_main_parameters {
                            cursor: cursor.clone().map(JsonValue::Str),
                            limit: limit.map(|value| JsonValue::Num(value.into())),
                            priority: None,
                            reasons: None,
                            seenAt: None,
                            extras: vec![],
                        },
                    )?
                    .http,
                };
            if json {
                pretty_body(response.body())
            } else {
                format_human(&invocation, response.body())
            }
        },
    )
}

fn parse_body(body: &[u8]) -> Result<Value, CliFailure> {
    serde_json::from_slice(body).map_err(|source| CliFailure::Json {
        operation: "format SDK response JSON",
        source,
    })
}

fn pretty_body(body: &[u8]) -> Result<String, CliFailure> {
    let value = parse_body(body)?;
    let text = serde_json::to_string_pretty(&value).map_err(|source| CliFailure::Json {
        operation: "format SDK response JSON",
        source,
    })?;
    Ok(format!("{text}\n"))
}

fn format_human(invocation: &ReadInvocation, body: &[u8]) -> Result<String, CliFailure> {
    let value = parse_body(body)?;
    Ok(match invocation {
        ReadInvocation::Profile { .. } => format_profile(&value),
        ReadInvocation::Timeline { .. } => format_timeline(&value),
        ReadInvocation::Thread { .. } => format_thread(&value),
        ReadInvocation::Notifications { .. } => format_notifications(&value),
    })
}

fn format_profile(value: &Value) -> String {
    let mut out = String::new();
    let handle = value
        .get("handle")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let did = value
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if let Some(name) = value
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "{name} (@{handle})");
    } else {
        let _ = writeln!(out, "@{handle}");
    }
    let _ = writeln!(out, "did: {did}");
    if let Some(description) = value
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "{description}");
    }
    let mut stats = Vec::new();
    if let Some(n) = value.get("followersCount").and_then(Value::as_u64) {
        stats.push(format!("followers={n}"));
    }
    if let Some(n) = value.get("followsCount").and_then(Value::as_u64) {
        stats.push(format!("follows={n}"));
    }
    if let Some(n) = value.get("postsCount").and_then(Value::as_u64) {
        stats.push(format!("posts={n}"));
    }
    if !stats.is_empty() {
        let _ = writeln!(out, "{}", stats.join(" "));
    }
    out
}

fn format_post_entry(out: &mut String, post: &Value, indent: usize) {
    let pad = " ".repeat(indent);
    let author = post
        .pointer("/author/handle")
        .and_then(Value::as_str)
        .or_else(|| post.pointer("/author/did").and_then(Value::as_str))
        .unwrap_or("unknown");
    let created = post
        .pointer("/record/createdAt")
        .and_then(Value::as_str)
        .or_else(|| post.get("indexedAt").and_then(Value::as_str))
        .unwrap_or("");
    let text = post
        .pointer("/record/text")
        .and_then(Value::as_str)
        .unwrap_or("");
    let uri = post.get("uri").and_then(Value::as_str).unwrap_or("");
    if created.is_empty() {
        let _ = writeln!(out, "{pad}@{author}");
    } else {
        let _ = writeln!(out, "{pad}@{author}  {created}");
    }
    for line in text.lines() {
        let _ = writeln!(out, "{pad}  {line}");
    }
    if !uri.is_empty() {
        let _ = writeln!(out, "{pad}  uri: {uri}");
    }
}

fn format_timeline(value: &Value) -> String {
    let mut out = String::new();
    let feed = value.get("feed").and_then(Value::as_array);
    match feed {
        Some(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                }
                let post = item.get("post").unwrap_or(item);
                format_post_entry(&mut out, post, 0);
            }
        }
        _ => {
            let _ = writeln!(out, "No posts.");
        }
    }
    if let Some(cursor) = value
        .get("cursor")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "cursor={cursor}");
    }
    out
}

fn format_thread_node(out: &mut String, node: &Value, indent: usize) {
    if let Some(parent) = node.get("parent") {
        format_thread_node(out, parent, indent);
    }
    if let Some(post) = node.get("post") {
        if !out.is_empty() {
            out.push('\n');
        }
        format_post_entry(out, post, indent);
    } else if let Some(uri) = node.get("uri").and_then(Value::as_str) {
        let pad = " ".repeat(indent);
        let kind = node
            .get("$type")
            .and_then(Value::as_str)
            .unwrap_or("unavailable");
        let _ = writeln!(out, "{pad}[{kind}] {uri}");
    }
    if let Some(replies) = node.get("replies").and_then(Value::as_array) {
        for reply in replies {
            format_thread_node(out, reply, indent + 2);
        }
    }
}

fn format_thread(value: &Value) -> String {
    let mut out = String::new();
    if let Some(thread) = value.get("thread") {
        format_thread_node(&mut out, thread, 0);
    }
    if out.is_empty() {
        let _ = writeln!(out, "No thread posts.");
    }
    out
}

fn format_notifications(value: &Value) -> String {
    let mut out = String::new();
    let items = value.get("notifications").and_then(Value::as_array);
    match items {
        Some(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                }
                let state = if item.get("isRead").and_then(Value::as_bool).unwrap_or(false) {
                    "read"
                } else {
                    "unread"
                };
                let reason = item
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("event");
                let author = item
                    .pointer("/author/handle")
                    .and_then(Value::as_str)
                    .or_else(|| item.pointer("/author/did").and_then(Value::as_str))
                    .unwrap_or("unknown");
                let indexed = item.get("indexedAt").and_then(Value::as_str).unwrap_or("");
                let _ = writeln!(out, "[{state}] {reason} from @{author}  {indexed}");
                if let Some(text) = item
                    .pointer("/record/text")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    for line in text.lines() {
                        let _ = writeln!(out, "  {line}");
                    }
                }
                if let Some(uri) = item.get("uri").and_then(Value::as_str) {
                    let _ = writeln!(out, "  uri: {uri}");
                }
            }
        }
        _ => {
            let _ = writeln!(out, "No notifications.");
        }
    }
    if let Some(cursor) = value
        .get("cursor")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "cursor={cursor}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_formatting_keeps_cursor_and_unknown_fields_in_json_mode() {
        let body = br#"{"feed":[],"cursor":"next-page","extra":{"text":"quoted \\\" value"}}"#;
        let rendered = pretty_body(body).unwrap();
        assert!(rendered.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&rendered).unwrap(),
            serde_json::from_slice::<Value>(body).unwrap()
        );
        assert_eq!(
            serde_json::from_str::<Value>(&rendered).unwrap()["cursor"],
            "next-page"
        );
    }

    #[test]
    fn human_formatting_renders_profile_timeline_thread_and_notifications() {
        let profile = format_human(
            &ReadInvocation::Profile {
                actor: None,
                json: false,
            },
            br#"{"did":"did:plc:alice","handle":"alice.test","displayName":"Alice","followersCount":3}"#,
        )
        .unwrap();
        assert!(profile.contains("Alice (@alice.test)"));
        assert!(profile.contains("did: did:plc:alice"));
        assert!(profile.contains("followers=3"));

        let timeline = format_human(
            &ReadInvocation::Timeline {
                limit: None,
                cursor: None,
                json: false,
            },
            br#"{"feed":[{"post":{"uri":"at://did:plc:alice/app.bsky.feed.post/1","author":{"handle":"alice.test"},"record":{"text":"hello world","createdAt":"2026-12-01T00:00:00Z"}}}],"cursor":"c1"}"#,
        )
        .unwrap();
        assert!(timeline.contains("@alice.test  2026-12-01T00:00:00Z"));
        assert!(timeline.contains("  hello world"));
        assert!(timeline.contains("cursor=c1"));

        let empty_timeline = format_human(
            &ReadInvocation::Timeline {
                limit: None,
                cursor: None,
                json: false,
            },
            br#"{"feed":[]}"#,
        )
        .unwrap();
        assert_eq!(empty_timeline, "No posts.\n");

        let thread = format_human(
            &ReadInvocation::Thread {
                uri: "at://did:plc:alice/app.bsky.feed.post/1".into(),
                depth: None,
                json: false,
            },
            br#"{"thread":{"post":{"uri":"at://did:plc:alice/app.bsky.feed.post/1","author":{"handle":"alice.test"},"record":{"text":"root"}},"replies":[{"post":{"uri":"at://did:plc:bob/app.bsky.feed.post/2","author":{"handle":"bob.test"},"record":{"text":"reply"}}}]}}"#,
        )
        .unwrap();
        assert!(thread.contains("@alice.test"));
        assert!(thread.contains("  @bob.test"));

        let notifications = format_human(
            &ReadInvocation::Notifications {
                limit: None,
                cursor: None,
                json: false,
            },
            br#"{"notifications":[{"isRead":false,"reason":"reply","author":{"handle":"bob.test"},"indexedAt":"2026-12-01T00:00:00Z","uri":"at://did:plc:bob/app.bsky.feed.post/2","record":{"text":"hi"}}]}"#,
        )
        .unwrap();
        assert!(notifications.contains("[unread] reply from @bob.test"));
        assert!(notifications.contains("  hi"));
    }
}
