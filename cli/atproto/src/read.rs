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
            let client = Client::new().map_err(CliFailure::Sdk)?;
            match &invocation {
                ReadInvocation::Profile { actor, .. } => {
                    let response = sdk::get_profile(
                        &client,
                        context,
                        lexicon::app_bsky_actor_getProfile__defs_main_parameters {
                            actor: actor.clone().unwrap_or_else(|| did.to_owned()),
                            extras: vec![],
                        },
                    )
                    .map_err(CliFailure::Sdk)?;
                    if json {
                        pretty_body(response.http.body())
                    } else {
                        Ok(format_profile(&response.output))
                    }
                }
                ReadInvocation::Timeline { limit, cursor, .. } => {
                    let response = sdk::get_timeline(
                        &client,
                        context,
                        lexicon::app_bsky_feed_getTimeline__defs_main_parameters {
                            algorithm: None,
                            cursor: cursor.clone(),
                            limit: limit.map(Into::into),
                            extras: vec![],
                        },
                    )
                    .map_err(CliFailure::Sdk)?;
                    if json {
                        pretty_body(response.http.body())
                    } else {
                        Ok(format_timeline(&response.output))
                    }
                }
                ReadInvocation::Thread { uri, depth, .. } => {
                    let response = sdk::get_post_thread(
                        &client,
                        context,
                        lexicon::app_bsky_feed_getPostThread__defs_main_parameters {
                            uri: uri.clone(),
                            depth: depth.map(Into::into),
                            parentHeight: None,
                            extras: vec![],
                        },
                    )
                    .map_err(CliFailure::Sdk)?;
                    if json {
                        pretty_body(response.http.body())
                    } else {
                        Ok(format_thread(&response.output))
                    }
                }
                ReadInvocation::Notifications { limit, cursor, .. } => {
                    let response = sdk::list_notifications(
                        &client,
                        context,
                        lexicon::app_bsky_notification_listNotifications__defs_main_parameters {
                            cursor: cursor.clone(),
                            limit: limit.map(Into::into),
                            priority: None,
                            reasons: None,
                            seenAt: None,
                            extras: vec![],
                        },
                    )
                    .map_err(CliFailure::Sdk)?;
                    if json {
                        pretty_body(response.http.body())
                    } else {
                        Ok(format_notifications(&response.output))
                    }
                }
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

fn json_str_field<'a>(value: &'a JsonValue, key: &str) -> Option<&'a str> {
    let JsonValue::Obj(fields) = value else {
        return None;
    };
    fields.iter().find_map(|(name, field)| {
        if name == key {
            match field {
                JsonValue::Str(text) => Some(text.as_str()),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn format_profile(profile: &lexicon::app_bsky_actor_getProfile__defs_main_output_schema) -> String {
    let profile = &profile.0;
    let mut out = String::new();
    let handle = if profile.handle.is_empty() {
        "unknown"
    } else {
        profile.handle.as_str()
    };
    let did = if profile.did.is_empty() {
        "unknown"
    } else {
        profile.did.as_str()
    };
    if let Some(name) = profile.displayName.as_deref().filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "{name} (@{handle})");
    } else {
        let _ = writeln!(out, "@{handle}");
    }
    let _ = writeln!(out, "did: {did}");
    if let Some(description) = profile.description.as_deref().filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "{description}");
    }
    let mut stats = Vec::new();
    if let Some(n) = &profile.followersCount {
        stats.push(format!("followers={n}"));
    }
    if let Some(n) = &profile.followsCount {
        stats.push(format!("follows={n}"));
    }
    if let Some(n) = &profile.postsCount {
        stats.push(format!("posts={n}"));
    }
    if !stats.is_empty() {
        let _ = writeln!(out, "{}", stats.join(" "));
    }
    out
}

fn format_post_entry(
    out: &mut String,
    post: &lexicon::app_bsky_feed_defs_postView__defs_postView,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    let author = if !post.author.handle.is_empty() {
        post.author.handle.as_str()
    } else if !post.author.did.is_empty() {
        post.author.did.as_str()
    } else {
        "unknown"
    };
    let created = json_str_field(&post.record, "createdAt")
        .filter(|s| !s.is_empty())
        .or(Some(post.indexedAt.as_str()).filter(|s| !s.is_empty()))
        .unwrap_or("");
    let text = json_str_field(&post.record, "text").unwrap_or("");
    if created.is_empty() {
        let _ = writeln!(out, "{pad}@{author}");
    } else {
        let _ = writeln!(out, "{pad}@{author}  {created}");
    }
    for line in text.lines() {
        let _ = writeln!(out, "{pad}  {line}");
    }
    if !post.uri.is_empty() {
        let _ = writeln!(out, "{pad}  uri: {}", post.uri);
    }
}

fn format_timeline(
    timeline: &lexicon::app_bsky_feed_getTimeline__defs_main_output_schema,
) -> String {
    let mut out = String::new();
    if timeline.feed.is_empty() {
        let _ = writeln!(out, "No posts.");
    } else {
        for (index, item) in timeline.feed.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            format_post_entry(&mut out, &item.post, 0);
        }
    }
    if let Some(cursor) = timeline.cursor.as_deref().filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "cursor={cursor}");
    }
    out
}

fn format_unavailable_thread_node(out: &mut String, kind: &str, uri: &str, indent: usize) {
    let pad = " ".repeat(indent);
    let _ = writeln!(out, "{pad}[{kind}] {uri}");
}

fn format_otherwise_thread_node(
    out: &mut String,
    kind: &str,
    extras: &[(
        String,
        necoherence::semantic_codegen_runtime::Nullable<JsonValue>,
    )],
    indent: usize,
) {
    if let Some(uri) = extras.iter().find_map(|(k, v)| {
        if k == "uri" {
            match v {
                necoherence::semantic_codegen_runtime::Nullable::Value(JsonValue::Str(s)) => {
                    Some(s.as_str())
                }
                _ => None,
            }
        } else {
            None
        }
    }) {
        format_unavailable_thread_node(out, kind, uri, indent);
    }
}

fn format_thread_view_post(
    out: &mut String,
    parent: Option<
        &lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_parent,
    >,
    post: &lexicon::app_bsky_feed_defs_postView__defs_postView,
    replies: Option<
        &lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_replies,
    >,
    indent: usize,
) {
    if let Some(parent) = parent {
        format_parent_node(out, parent, indent);
    }
    if !out.is_empty() {
        out.push('\n');
    }
    format_post_entry(out, post, indent);
    if let Some(replies) = replies {
        for reply in &replies.0 {
            format_reply_node(out, reply, indent + 2);
        }
    }
}

fn format_parent_node(
    out: &mut String,
    parent: &lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_parent,
    indent: usize,
) {
    use lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_parent as Parent;
    match parent {
        Parent::app_bsky_feed_defs_threadViewPost(node) => {
            format_thread_view_post(
                out,
                node.parent.as_deref(),
                &node.post,
                node.replies.as_ref(),
                indent,
            );
        }
        Parent::app_bsky_feed_defs_notFoundPost(node) => {
            format_unavailable_thread_node(out, &node._type, &node.uri, indent);
        }
        Parent::app_bsky_feed_defs_blockedPost(node) => {
            format_unavailable_thread_node(out, &node._type, &node.uri, indent);
        }
        Parent::otherwise(node) => {
            format_otherwise_thread_node(out, &node._type, &node.extras, indent);
        }
    }
}

fn format_reply_node(
    out: &mut String,
    reply: &lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_replies_items,
    indent: usize,
) {
    use lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_replies_items as Reply;
    match reply {
        Reply::app_bsky_feed_defs_threadViewPost(node) => {
            format_thread_view_post(
                out,
                node.parent.as_ref(),
                &node.post,
                node.replies.as_ref(),
                indent,
            );
        }
        Reply::app_bsky_feed_defs_notFoundPost(node) => {
            format_unavailable_thread_node(out, &node._type, &node.uri, indent);
        }
        Reply::app_bsky_feed_defs_blockedPost(node) => {
            format_unavailable_thread_node(out, &node._type, &node.uri, indent);
        }
        Reply::otherwise(node) => {
            format_otherwise_thread_node(out, &node._type, &node.extras, indent);
        }
    }
}

fn format_thread(thread: &lexicon::app_bsky_feed_getPostThread__defs_main_output_schema) -> String {
    use lexicon::app_bsky_feed_getPostThread__defs_main_output_schema_properties_thread as Thread;
    let mut out = String::new();
    match &thread.thread {
        Thread::app_bsky_feed_defs_threadViewPost(node) => {
            format_thread_view_post(
                &mut out,
                node.parent.as_ref(),
                &node.post,
                node.replies.as_ref(),
                0,
            );
        }
        Thread::app_bsky_feed_defs_notFoundPost(node) => {
            format_unavailable_thread_node(&mut out, &node._type, &node.uri, 0);
        }
        Thread::app_bsky_feed_defs_blockedPost(node) => {
            format_unavailable_thread_node(&mut out, &node._type, &node.uri, 0);
        }
        Thread::otherwise(node) => {
            format_otherwise_thread_node(&mut out, &node._type, &node.extras, 0);
        }
    }
    if out.is_empty() {
        let _ = writeln!(out, "No thread posts.");
    }
    out
}

fn format_notifications(
    notifications: &lexicon::app_bsky_notification_listNotifications__defs_main_output_schema,
) -> String {
    let mut out = String::new();
    if notifications.notifications.is_empty() {
        let _ = writeln!(out, "No notifications.");
    } else {
        for (index, item) in notifications.notifications.iter().enumerate() {
            if index > 0 {
                out.push('\n');
            }
            let state = if item.isRead { "read" } else { "unread" };
            let reason = if item.reason.is_empty() {
                "event"
            } else {
                item.reason.as_str()
            };
            let author = if !item.author.handle.is_empty() {
                item.author.handle.as_str()
            } else if !item.author.did.is_empty() {
                item.author.did.as_str()
            } else {
                "unknown"
            };
            let _ = writeln!(out, "[{state}] {reason} from @{author}  {}", item.indexedAt);
            if let Some(text) = json_str_field(&item.record, "text").filter(|s| !s.is_empty()) {
                for line in text.lines() {
                    let _ = writeln!(out, "  {line}");
                }
            }
            if !item.uri.is_empty() {
                let _ = writeln!(out, "  uri: {}", item.uri);
            }
        }
    }
    if let Some(cursor) = notifications.cursor.as_deref().filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "cursor={cursor}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile_basic(
        did: &str,
        handle: &str,
    ) -> lexicon::app_bsky_actor_defs_profileViewBasic__defs_profileViewBasic {
        lexicon::app_bsky_actor_defs_profileViewBasic__defs_profileViewBasic {
            associated: None,
            avatar: None,
            createdAt: None,
            debug: None,
            did: did.to_owned(),
            displayName: None,
            handle: handle.to_owned(),
            labels: None,
            pronouns: None,
            status: None,
            verification: None,
            viewer: None,
            extras: vec![],
        }
    }

    fn post_view(
        uri: &str,
        did: &str,
        handle: &str,
        text: &str,
        created_at: Option<&str>,
    ) -> lexicon::app_bsky_feed_defs_postView__defs_postView {
        let mut fields = vec![("text".to_owned(), JsonValue::Str(text.to_owned()))];
        if let Some(created_at) = created_at {
            fields.push((
                "createdAt".to_owned(),
                JsonValue::Str(created_at.to_owned()),
            ));
        }
        lexicon::app_bsky_feed_defs_postView__defs_postView {
            author: profile_basic(did, handle),
            bookmarkCount: None,
            cid: "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            debug: None,
            embed: None,
            indexedAt: String::new(),
            labels: None,
            likeCount: None,
            quoteCount: None,
            record: JsonValue::Obj(fields),
            replyCount: None,
            repostCount: None,
            threadgate: None,
            uri: uri.to_owned(),
            viewer: None,
            extras: vec![],
        }
    }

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
        let profile = format_profile(
            &lexicon::app_bsky_actor_getProfile__defs_main_output_schema(
                lexicon::app_bsky_actor_defs_profileViewDetailed__defs_profileViewDetailed {
                    associated: None,
                    avatar: None,
                    banner: None,
                    createdAt: None,
                    debug: None,
                    description: None,
                    did: "did:plc:alice".to_owned(),
                    displayName: Some("Alice".to_owned()),
                    followersCount: Some(3u64.into()),
                    followsCount: None,
                    handle: "alice.test".to_owned(),
                    indexedAt: None,
                    joinedViaStarterPack: None,
                    labels: None,
                    pinnedPost: None,
                    postsCount: None,
                    pronouns: None,
                    status: None,
                    verification: None,
                    viewer: None,
                    website: None,
                    extras: vec![],
                },
            ),
        );
        assert!(profile.contains("Alice (@alice.test)"));
        assert!(profile.contains("did: did:plc:alice"));
        assert!(profile.contains("followers=3"));

        let timeline = format_timeline(
            &lexicon::app_bsky_feed_getTimeline__defs_main_output_schema {
                cursor: Some("c1".to_owned()),
                feed: vec![
                    lexicon::app_bsky_feed_defs_feedViewPost__defs_feedViewPost {
                        feedContext: None,
                        opThreadPostCount: None,
                        opThreadPostIndex: None,
                        post: post_view(
                            "at://did:plc:alice/app.bsky.feed.post/1",
                            "did:plc:alice",
                            "alice.test",
                            "hello world",
                            Some("2026-12-01T00:00:00Z"),
                        ),
                        reason: None,
                        reply: None,
                        reqId: None,
                        extras: vec![],
                    },
                ],
                extras: vec![],
            },
        );
        assert!(timeline.contains("@alice.test  2026-12-01T00:00:00Z"));
        assert!(timeline.contains("  hello world"));
        assert!(timeline.contains("cursor=c1"));

        let empty_timeline = format_timeline(
            &lexicon::app_bsky_feed_getTimeline__defs_main_output_schema {
                cursor: None,
                feed: vec![],
                extras: vec![],
            },
        );
        assert_eq!(empty_timeline, "No posts.\n");

        let thread = format_thread(
            &lexicon::app_bsky_feed_getPostThread__defs_main_output_schema {
                thread: lexicon::app_bsky_feed_getPostThread__defs_main_output_schema_properties_thread::app_bsky_feed_defs_threadViewPost(
                    lexicon::app_bsky_feed_getPostThread__defs_main_output_schema_properties_thread__variant_app_bsky_feed_defs_threadViewPost {
                        _type: "app.bsky.feed.defs#threadViewPost".to_owned(),
                        parent: None,
                        post: post_view(
                            "at://did:plc:alice/app.bsky.feed.post/1",
                            "did:plc:alice",
                            "alice.test",
                            "root",
                            None,
                        ),
                        replies: Some(
                            lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_replies(vec![
                                lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_replies_items::app_bsky_feed_defs_threadViewPost(
                                    lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost_properties_replies_items__variant_app_bsky_feed_defs_threadViewPost {
                                        _type: "app.bsky.feed.defs#threadViewPost".to_owned(),
                                        parent: None,
                                        post: post_view(
                                            "at://did:plc:bob/app.bsky.feed.post/2",
                                            "did:plc:bob",
                                            "bob.test",
                                            "reply",
                                            None,
                                        ),
                                        replies: None,
                                        threadContext: None,
                                        extras: vec![],
                                    },
                                ),
                            ]),
                        ),
                        threadContext: None,
                        extras: vec![],
                    },
                ),
                threadgate: None,
                extras: vec![],
            },
        );
        assert!(thread.contains("@alice.test"));
        assert!(thread.contains("  @bob.test"));

        let notifications = format_notifications(
            &lexicon::app_bsky_notification_listNotifications__defs_main_output_schema {
                cursor: None,
                notifications: vec![
                    lexicon::app_bsky_notification_listNotifications_notification__defs_notification {
                        author: lexicon::app_bsky_actor_defs_profileView__defs_profileView {
                            associated: None,
                            avatar: None,
                            createdAt: None,
                            debug: None,
                            description: None,
                            did: "did:plc:bob".to_owned(),
                            displayName: None,
                            handle: "bob.test".to_owned(),
                            indexedAt: None,
                            labels: None,
                            pronouns: None,
                            status: None,
                            verification: None,
                            viewer: None,
                            extras: vec![],
                        },
                        cid: "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                        indexedAt: "2026-12-01T00:00:00Z".to_owned(),
                        isRead: false,
                        labels: None,
                        reason: "reply".to_owned(),
                        reasonSubject: None,
                        record: JsonValue::Obj(vec![(
                            "text".to_owned(),
                            JsonValue::Str("hi".to_owned()),
                        )]),
                        starterPack: None,
                        uri: "at://did:plc:bob/app.bsky.feed.post/2".to_owned(),
                        extras: vec![],
                    },
                ],
                priority: None,
                seenAt: None,
                extras: vec![],
            },
        );
        assert!(notifications.contains("[unread] reply from @bob.test"));
        assert!(notifications.contains("  hi"));
    }
}
