use crate::{
    failure::UsageFailure,
    goal::{GoalInputSource, GoalInvocation},
    invocation::{ConfigInvocation, Invocation},
    read::ReadInvocation,
};

pub struct Command {
    pub name: &'static str,
    pub syntax: &'static str,
    pub summary: &'static str,
    pub parse: fn(&[String]) -> Result<Invocation, UsageFailure>,
}

pub static COMMANDS: &[Command] = &[
    Command {
        name: "help",
        syntax: "help [COMMAND]",
        summary: "Show available commands or one command's usage",
        parse: parse_help,
    },
    Command {
        name: "version",
        syntax: "version",
        summary: "Show package version and source revision",
        parse: parse_version,
    },
    Command {
        name: "repl",
        syntax: "repl",
        summary: "Start an interactive command session",
        parse: parse_repl,
    },
    Command {
        name: "config",
        syntax: "config get KEY | config set KEY VALUE | config unset KEY | config list | config path",
        summary: "Read, save, reset, or list CLI settings (endpoints and confirm-post)",
        parse: parse_config,
    },
    Command {
        name: "login",
        syntax: "login HANDLE [--no-browser] | login app-password IDENTIFIER",
        summary: "Log in with OAuth or a hidden app password",
        parse: parse_login,
    },
    Command {
        name: "whoami",
        syntax: "whoami [--verbose|-v]",
        summary: "Show the active session's DID and handle",
        parse: parse_whoami,
    },
    Command {
        name: "logout",
        syntax: "logout [--force|-f]",
        summary: "Delete the active session",
        parse: parse_logout,
    },
    Command {
        name: "profile",
        syntax: "profile [ACTOR] [--json]",
        summary: "Read a profile, defaulting to the active account",
        parse: parse_profile,
    },
    Command {
        name: "timeline",
        syntax: "timeline [--limit N] [--cursor CURSOR] [--json]",
        summary: "Read the active account's timeline",
        parse: parse_timeline,
    },
    Command {
        name: "thread",
        syntax: "thread URI [--depth N] [--json]",
        summary: "Read a post thread",
        parse: parse_thread,
    },
    Command {
        name: "notifications",
        syntax: "notifications [--limit N] [--cursor CURSOR] [--json]",
        summary: "Read the active account's notifications",
        parse: parse_notifications,
    },
    Command {
        name: "post",
        syntax: "post [--yes|-y] [--] TEXT",
        summary: "Publish a text post with the active account (confirms y/N by default)",
        parse: parse_post,
    },
    Command {
        name: "goal",
        syntax: "goal [GOAL [--recipe RECIPE] [--input PORT=JSON] [--input-file PORT=PATH] [--media-type SITE=TYPE] [--output-file PATH]]",
        summary: "List goals, or run one goal with the active session",
        parse: parse_goal,
    },
];

pub fn parse(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    parse_with_terminal(arguments, false)
}

pub fn parse_with_terminal(
    arguments: &[String],
    interactive: bool,
) -> Result<Invocation, UsageFailure> {
    let Some((name, rest)) = arguments.split_first() else {
        return Ok(if interactive {
            Invocation::Repl
        } else {
            Invocation::Help(None)
        });
    };
    if matches!(name.as_str(), "--help" | "-h") {
        return if rest.is_empty() {
            Ok(Invocation::Help(None))
        } else {
            parse_help(rest)
        };
    }
    if matches!(name.as_str(), "--version" | "-V") {
        return if rest.is_empty() {
            Ok(Invocation::Version)
        } else {
            Err(usage("version", "this command takes no arguments"))
        };
    }
    let command = find(name)
        .ok_or_else(|| usage(name, "unknown command; use help to list available commands"))?;
    if requests_help(rest) {
        return Ok(Invocation::Help(Some(command.name.to_owned())));
    }
    (command.parse)(rest)
}

fn requests_help(arguments: &[String]) -> bool {
    for argument in arguments {
        if argument == "--" {
            return false;
        }
        if matches!(argument.as_str(), "--help" | "-h") {
            return true;
        }
    }
    false
}

pub fn find(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|command| command.name == name)
}

fn parse_help(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    match arguments {
        [] => Ok(Invocation::Help(None)),
        [name] if find(name).is_some() => Ok(Invocation::Help(Some(name.clone()))),
        _ => Err(usage(
            "help",
            "expected help [COMMAND] with a known command",
        )),
    }
}

fn parse_version(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    match arguments {
        [] => Ok(Invocation::Version),
        _ => Err(usage("version", "this command takes no arguments")),
    }
}

fn parse_repl(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    match arguments {
        [] => Ok(Invocation::Repl),
        _ => Err(usage("repl", "this command takes no arguments")),
    }
}

fn parse_config(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    let invocation = match arguments {
        [action, key] if action == "get" => ConfigInvocation::Get { key: key.clone() },
        [action, key, value] if action == "set" => ConfigInvocation::Set {
            key: key.clone(),
            value: value.clone(),
        },
        [action, key] if action == "unset" => ConfigInvocation::Unset { key: key.clone() },
        [action] if action == "list" => ConfigInvocation::List,
        [action] if action == "path" => ConfigInvocation::Path,
        _ => {
            return Err(usage(
                "config",
                "expected config get KEY, config set KEY VALUE, config unset KEY, config list, or config path",
            ))
        }
    };
    Ok(Invocation::Config(invocation))
}

fn parse_login(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    match arguments {
        [method, identifier] if method == "app-password" => {
            neco_atproto_core::AtIdentifier::new(identifier.clone()).map_err(|error| {
                usage("login", "identifier must be a valid account handle (such as account.example.com) or DID (starting with did:)").with_source(error)
            })?;
            Ok(Invocation::LoginAppPassword {
                identifier: identifier.clone(),
            })
        }
        [handle] if handle != "app-password" && !handle.starts_with('-') => {
            Ok(Invocation::LoginOAuth {
                handle: handle.clone(),
                no_browser: false,
            })
        }
        [handle, option]
            if handle != "app-password" && !handle.starts_with('-') && option == "--no-browser" =>
        {
            Ok(Invocation::LoginOAuth {
                handle: handle.clone(),
                no_browser: true,
            })
        }
        _ => Err(usage(
            "login",
            "expected login HANDLE [--no-browser] or login app-password IDENTIFIER",
        )),
    }
}

fn parse_whoami(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    match arguments {
        [] => Ok(Invocation::Whoami { verbose: false }),
        [flag] if matches!(flag.as_str(), "--verbose" | "-v") => {
            Ok(Invocation::Whoami { verbose: true })
        }
        _ => Err(usage("whoami", "expected whoami [--verbose|-v]")),
    }
}

fn parse_logout(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    match arguments {
        [] => Ok(Invocation::Logout { force: false }),
        [flag] if matches!(flag.as_str(), "--force" | "-f") => {
            Ok(Invocation::Logout { force: true })
        }
        _ => Err(usage("logout", "expected logout [--force|-f]")),
    }
}

fn parse_profile(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    let mut actor = None;
    let mut json = false;
    for argument in arguments {
        match argument.as_str() {
            "--json" if !json => json = true,
            "--json" => return Err(usage("profile", "duplicate --json option")),
            value if value.starts_with('-') => {
                return Err(usage("profile", "expected profile [ACTOR] [--json]"));
            }
            value if actor.is_none() => {
                let parsed = neco_atproto_core::AtIdentifier::new(value.to_owned()).map_err(
                    |error| {
                        usage(
                            "profile",
                            "actor must be a valid account handle (such as account.example.com) or DID (starting with did:)",
                        )
                        .with_source(error)
                    },
                )?;
                actor = Some(parsed.as_str().to_owned());
            }
            _ => return Err(usage("profile", "expected profile [ACTOR] [--json]")),
        }
    }
    Ok(Invocation::Read(ReadInvocation::Profile { actor, json }))
}

fn parse_page(
    command: &str,
    arguments: &[String],
) -> Result<(Option<u8>, Option<String>, bool), UsageFailure> {
    let mut limit = None;
    let mut cursor = None;
    let mut json = false;
    let mut remaining = arguments;
    while let Some((argument, rest)) = remaining.split_first() {
        match argument.as_str() {
            "--json" if !json => {
                json = true;
                remaining = rest;
            }
            "--limit" if limit.is_none() => {
                let Some((value, after)) = rest.split_first() else {
                    return Err(usage(command, "expected a value after --limit"));
                };
                limit = Some(
                    value
                        .parse::<u8>()
                        .ok()
                        .filter(|n| (1..=100).contains(n))
                        .ok_or_else(|| usage(command, "limit must be an integer from 1 to 100"))?,
                );
                remaining = after;
            }
            "--cursor" if cursor.is_none() => {
                let Some((value, after)) = rest.split_first() else {
                    return Err(usage(command, "expected a value after --cursor"));
                };
                cursor = Some(value.clone());
                remaining = after;
            }
            _ => {
                return Err(usage(
                    command,
                    "expected [--limit N] [--cursor CURSOR] [--json]",
                ))
            }
        }
    }
    Ok((limit, cursor, json))
}

fn parse_timeline(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    let (limit, cursor, json) = parse_page("timeline", arguments)?;
    Ok(Invocation::Read(ReadInvocation::Timeline {
        limit,
        cursor,
        json,
    }))
}

fn parse_notifications(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    let (limit, cursor, json) = parse_page("notifications", arguments)?;
    Ok(Invocation::Read(ReadInvocation::Notifications {
        limit,
        cursor,
        json,
    }))
}

fn parse_thread(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    let mut uri = None;
    let mut depth = None;
    let mut json = false;
    let mut remaining = arguments;
    while let Some((argument, rest)) = remaining.split_first() {
        match argument.as_str() {
            "--json" if !json => {
                json = true;
                remaining = rest;
            }
            "--depth" if depth.is_none() => {
                let Some((value, after)) = rest.split_first() else {
                    return Err(usage("thread", "expected a value after --depth"));
                };
                depth = Some(
                    value
                        .parse::<u16>()
                        .ok()
                        .filter(|n| *n <= 1000)
                        .ok_or_else(|| {
                            usage("thread", "depth must be an integer from 0 to 1000")
                        })?,
                );
                remaining = after;
            }
            value if !value.starts_with('-') && uri.is_none() => {
                uri = Some(value.to_owned());
                remaining = rest;
            }
            _ => return Err(usage("thread", "expected thread URI [--depth N] [--json]")),
        }
    }
    let uri = uri.ok_or_else(|| usage("thread", "expected thread URI [--depth N] [--json]"))?;
    let uri = neco_atproto_core::AtUri::new(uri)
        .map_err(|error| {
            usage("thread", "URI must start with at:// and contain a valid repository identifier, with an optional collection and record key").with_source(error)
        })?
        .as_str()
        .to_owned();
    Ok(Invocation::Read(ReadInvocation::Thread {
        uri,
        depth,
        json,
    }))
}

fn parse_post(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    let mut yes = false;
    let mut positional_only = false;
    let mut text = None;
    for argument in arguments {
        if !positional_only {
            match argument.as_str() {
                "--" => {
                    positional_only = true;
                    continue;
                }
                "--yes" | "-y" if !yes => {
                    yes = true;
                    continue;
                }
                value if value.starts_with('-') => {
                    return Err(usage(
                        "post",
                        &format!("unknown option {value}; use -- before text starting with '-'"),
                    ));
                }
                _ => {}
            }
        }
        if text.is_some() {
            return Err(usage(
                "post",
                "expected post [--yes|-y] [--] TEXT with a single text argument",
            ));
        }
        text = Some(argument.clone());
    }
    match text {
        Some(text) if !text.is_empty() => Ok(Invocation::Post { text, yes }),
        _ => Err(usage(
            "post",
            "expected post [--yes|-y] [--] TEXT with nonempty text",
        )),
    }
}

fn parse_goal(arguments: &[String]) -> Result<Invocation, UsageFailure> {
    let Some((goal, mut remaining)) = arguments.split_first() else {
        return Ok(Invocation::Goal(GoalInvocation::List));
    };
    let goal = neco_atproto::goals::GoalId::parse(goal).ok_or_else(|| {
        usage(
            "goal",
            &format!("unknown goal {goal}; use goal to list goals"),
        )
    })?;
    let mut recipe = None;
    let mut inputs = Vec::new();
    let mut media_types = Vec::new();
    let mut output = None;
    while let [option, value, rest @ ..] = remaining {
        let pair = || {
            value
                .split_once('=')
                .filter(|(name, _)| !name.is_empty())
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .ok_or_else(|| usage("goal", &format!("{option} expects NAME=VALUE")))
        };
        match option.as_str() {
            "--recipe" if recipe.is_none() => {
                recipe = Some(
                    neco_atproto::goals::RecipeId::parse(value)
                        .filter(|recipe| recipe.goal() == goal)
                        .ok_or_else(|| {
                            usage(
                                "goal",
                                &format!("{value} is not a recipe of {}", goal.as_str()),
                            )
                        })?,
                );
            }
            "--input" => {
                let (port, text) = pair()?;
                inputs.push((port, GoalInputSource::Json(text)));
            }
            "--input-file" => {
                let (port, path) = pair()?;
                inputs.push((port, GoalInputSource::File(path.into())));
            }
            "--media-type" => media_types.push(pair()?),
            "--output-file" if output.is_none() => output = Some(value.into()),
            _ => return Err(usage("goal", "expected --recipe RECIPE, --input PORT=JSON, --input-file PORT=PATH, --media-type SITE=TYPE, or --output-file PATH")),
        }
        remaining = rest;
    }
    if !remaining.is_empty() {
        return Err(usage("goal", "expected a value after each option"));
    }
    Ok(Invocation::Goal(GoalInvocation::Run {
        goal,
        recipe,
        inputs,
        media_types,
        output,
    }))
}

pub fn usage(command: &str, detail: &str) -> UsageFailure {
    UsageFailure::new(command, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_entry_parses_its_command() {
        for command in COMMANDS {
            let arguments: Vec<String> = match command.name {
                "config" => vec!["config".into(), "path".into()],
                "login" => vec!["login".into(), "app-password".into(), "account.test".into()],
                "thread" => vec![
                    "thread".into(),
                    "at://did:plc:account/app.bsky.feed.post/key".into(),
                ],
                "post" => vec!["post".into(), "text".into()],
                "goal" => vec!["goal".into(), "session.current".into()],
                name => vec![name.into()],
            };
            assert!(parse(&arguments).is_ok(), "{}", command.name);
        }
    }

    #[test]
    fn standard_help_version_and_terminal_argless_flags_work() {
        assert_eq!(parse(&["--help".into()]).unwrap(), Invocation::Help(None));
        assert_eq!(parse(&["-h".into()]).unwrap(), Invocation::Help(None));
        assert_eq!(parse(&["--version".into()]).unwrap(), Invocation::Version);
        assert_eq!(parse(&["-V".into()]).unwrap(), Invocation::Version);
        assert_eq!(
            parse_with_terminal(&[], false).unwrap(),
            Invocation::Help(None)
        );
        assert_eq!(parse_with_terminal(&[], true).unwrap(), Invocation::Repl);
        assert_eq!(parse(&["repl".into()]).unwrap(), Invocation::Repl);
        assert_eq!(
            parse(&["post".into(), "--help".into()]).unwrap(),
            Invocation::Help(Some("post".into()))
        );
        assert_eq!(
            parse(&["post".into(), "-h".into()]).unwrap(),
            Invocation::Help(Some("post".into()))
        );
        assert_eq!(
            parse(&["logout".into(), "--help".into()]).unwrap(),
            Invocation::Help(Some("logout".into()))
        );
        assert_eq!(
            parse(&["login".into(), "--help".into()]).unwrap(),
            Invocation::Help(Some("login".into()))
        );
    }

    #[test]
    fn extra_arguments_are_usage_failures() {
        assert!(parse(&["version".into(), "extra".into()]).is_err());
        assert!(parse(&["help".into(), "unknown".into()]).is_err());
        assert!(parse(&["config".into(), "path".into(), "extra".into()]).is_err());
        assert!(parse(&["whoami".into(), "extra".into()]).is_err());
        assert!(parse(&["logout".into(), "extra".into()]).is_err());
        assert!(parse(&["login".into(), "app-password".into()]).is_err());
        assert!(parse(&["repl".into(), "extra".into()]).is_err());
    }

    #[test]
    fn config_supports_list_and_unset() {
        assert_eq!(
            parse(&["config".into(), "list".into()]).unwrap(),
            Invocation::Config(ConfigInvocation::List)
        );
        assert_eq!(
            parse(&["config".into(), "unset".into(), "pds-endpoint".into()]).unwrap(),
            Invocation::Config(ConfigInvocation::Unset {
                key: "pds-endpoint".into()
            })
        );
    }

    #[test]
    fn logout_and_whoami_parse_flags() {
        assert_eq!(
            parse(&["logout".into()]).unwrap(),
            Invocation::Logout { force: false }
        );
        assert_eq!(
            parse(&["logout".into(), "--force".into()]).unwrap(),
            Invocation::Logout { force: true }
        );
        assert_eq!(
            parse(&["logout".into(), "-f".into()]).unwrap(),
            Invocation::Logout { force: true }
        );
        assert_eq!(
            parse(&["whoami".into()]).unwrap(),
            Invocation::Whoami { verbose: false }
        );
        assert_eq!(
            parse(&["whoami".into(), "--verbose".into()]).unwrap(),
            Invocation::Whoami { verbose: true }
        );
        assert_eq!(
            parse(&["whoami".into(), "-v".into()]).unwrap(),
            Invocation::Whoami { verbose: true }
        );
    }

    #[test]
    fn post_parses_yes_flag_and_double_dash_and_rejects_unknown_flags() {
        let text = "投稿 with spaces\nand a newline";
        assert_eq!(
            parse(&["post".into(), text.into()]).unwrap(),
            Invocation::Post {
                text: text.into(),
                yes: false
            }
        );
        assert_eq!(
            parse(&["post".into(), "--yes".into(), text.into()]).unwrap(),
            Invocation::Post {
                text: text.into(),
                yes: true
            }
        );
        assert_eq!(
            parse(&["post".into(), "-y".into(), text.into()]).unwrap(),
            Invocation::Post {
                text: text.into(),
                yes: true
            }
        );
        assert_eq!(
            parse(&["post".into(), "--".into(), "--help".into()]).unwrap(),
            Invocation::Post {
                text: "--help".into(),
                yes: false
            }
        );
        for arguments in [
            vec!["post".into()],
            vec!["post".into(), "".into()],
            vec!["post".into(), "a".into(), "b".into()],
            vec!["post".into(), "--unknown".into()],
        ] {
            assert!(parse(&arguments).is_err(), "{arguments:?}");
        }
    }

    #[test]
    fn handle_login_selects_oauth_with_optional_browser() {
        assert_eq!(
            parse(&["login".into(), "bsky.app".into()]).unwrap(),
            Invocation::LoginOAuth {
                handle: "bsky.app".into(),
                no_browser: false
            }
        );
        assert_eq!(
            parse(&["login".into(), "bsky.app".into(), "--no-browser".into()]).unwrap(),
            Invocation::LoginOAuth {
                handle: "bsky.app".into(),
                no_browser: true
            }
        );
        assert!(parse(&["login".into(), "bsky.app".into(), "--other".into()]).is_err());
        assert!(parse(&[
            "login".into(),
            "bsky.app".into(),
            "--no-browser".into(),
            "extra".into()
        ])
        .is_err());
    }

    #[test]
    fn profile_parses_optional_actor_and_json_flag() {
        assert_eq!(
            parse(&["profile".into()]).unwrap(),
            Invocation::Read(ReadInvocation::Profile {
                actor: None,
                json: false
            })
        );
        assert_eq!(
            parse(&["profile".into(), "--json".into()]).unwrap(),
            Invocation::Read(ReadInvocation::Profile {
                actor: None,
                json: true
            })
        );
        for actor in ["account.test", "did:plc:account"] {
            assert_eq!(
                parse(&["profile".into(), actor.into(), "--json".into()]).unwrap(),
                Invocation::Read(ReadInvocation::Profile {
                    actor: Some(actor.into()),
                    json: true
                })
            );
        }
        assert!(parse(&["profile".into(), "--other".into()]).is_err());
        assert!(parse(&["profile".into(), "invalid".into()]).is_err());
        assert!(parse(&["profile".into(), "a".into(), "b".into()]).is_err());
    }

    #[test]
    fn paged_commands_parse_defaults_and_options_in_either_order() {
        for name in ["timeline", "notifications"] {
            let expected = |limit, cursor, json| {
                Invocation::Read(if name == "timeline" {
                    ReadInvocation::Timeline {
                        limit,
                        cursor,
                        json,
                    }
                } else {
                    ReadInvocation::Notifications {
                        limit,
                        cursor,
                        json,
                    }
                })
            };
            assert_eq!(parse(&[name.into()]).unwrap(), expected(None, None, false));
            assert_eq!(
                parse(&[name.into(), "--json".into()]).unwrap(),
                expected(None, None, true)
            );
            assert_eq!(
                parse(&[name.into(), "--limit".into(), "1".into()]).unwrap(),
                expected(Some(1), None, false)
            );
            assert_eq!(
                parse(&[name.into(), "--cursor".into(), "next".into()]).unwrap(),
                expected(None, Some("next".into()), false)
            );
            for options in [
                vec!["--limit", "100", "--cursor", "next", "--json"],
                vec!["--json", "--cursor", "next", "--limit", "100"],
            ] {
                let args: Vec<String> = std::iter::once(name)
                    .chain(options)
                    .map(str::to_owned)
                    .collect();
                assert_eq!(
                    parse(&args).unwrap(),
                    expected(Some(100), Some("next".into()), true)
                );
            }
        }
    }

    #[test]
    fn paged_commands_reject_invalid_missing_and_duplicate_options() {
        for name in ["timeline", "notifications"] {
            for options in [
                vec!["--limit", "0"],
                vec!["--limit", "101"],
                vec!["--limit", "-1"],
                vec!["--limit", "1.5"],
                vec!["--limit", "text"],
                vec!["--limit"],
                vec!["--cursor"],
                vec!["--other", "x"],
                vec!["extra"],
                vec!["--limit", "1", "--limit", "2"],
                vec!["--cursor", "a", "--cursor", "b"],
                vec!["--json", "--json"],
            ] {
                let args: Vec<String> = std::iter::once(name)
                    .chain(options)
                    .map(str::to_owned)
                    .collect();
                assert!(parse(&args).is_err(), "{args:?}");
            }
        }
    }

    #[test]
    fn thread_requires_uri_and_parses_optional_depth_and_json() {
        let uri = "at://did:plc:account/app.bsky.feed.post/key";
        assert_eq!(
            parse(&["thread".into(), uri.into()]).unwrap(),
            Invocation::Read(ReadInvocation::Thread {
                uri: uri.into(),
                depth: None,
                json: false
            })
        );
        for depth in [0, 1000] {
            assert_eq!(
                parse(&[
                    "thread".into(),
                    uri.into(),
                    "--depth".into(),
                    depth.to_string(),
                    "--json".into(),
                ])
                .unwrap(),
                Invocation::Read(ReadInvocation::Thread {
                    uri: uri.into(),
                    depth: Some(depth),
                    json: true
                })
            );
        }
        for options in [
            vec![],
            vec![uri, "--depth"],
            vec![uri, "--depth", "-1"],
            vec!["https://example.com/post"],
            vec!["invalid"],
            vec![uri, "--depth", "1001"],
            vec![uri, "--depth", "text"],
            vec![uri, "--depth", "1.5"],
            vec![uri, "--other", "1"],
            vec![uri, "extra"],
            vec![uri, "--depth", "1", "--depth", "2"],
        ] {
            let args: Vec<String> = std::iter::once("thread")
                .chain(options)
                .map(str::to_owned)
                .collect();
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn goal_parses_catalog_names_and_repeated_options() {
        assert_eq!(
            parse(&["goal".into()]).unwrap(),
            Invocation::Goal(GoalInvocation::List)
        );
        let args: Vec<String> = [
            "goal",
            "session.current",
            "--recipe",
            "session.current.refresh",
            "--input",
            "a=1",
            "--input-file",
            "b=x=y",
            "--media-type",
            "operation=image/png",
            "--input",
            "a={}",
        ]
        .map(str::to_owned)
        .to_vec();
        let Invocation::Goal(GoalInvocation::Run {
            goal,
            recipe,
            inputs,
            media_types,
            output,
        }) = parse(&args).unwrap()
        else {
            panic!("expected a goal run")
        };
        assert_eq!(goal.as_str(), "session.current");
        assert_eq!(
            recipe.map(|recipe| recipe.as_str()),
            Some("session.current.refresh")
        );
        assert_eq!(
            inputs,
            vec![
                ("a".into(), GoalInputSource::Json("1".into())),
                ("b".into(), GoalInputSource::File("x=y".into())),
                ("a".into(), GoalInputSource::Json("{}".into()))
            ]
        );
        assert_eq!(media_types, vec![("operation".into(), "image/png".into())]);
        assert_eq!(output, None);
        for options in [
            vec!["unknown.goal"],
            vec![
                "session.current",
                "--recipe",
                "profile.current.with-session",
            ],
            vec![
                "session.current",
                "--recipe",
                "session.current.refresh",
                "--recipe",
                "session.current.refresh",
            ],
            vec!["session.current", "--input", "=1"],
            vec!["session.current", "--input", "a"],
            vec!["session.current", "--input"],
            vec!["session.current", "--other", "x"],
        ] {
            let args: Vec<String> = std::iter::once("goal")
                .chain(options)
                .map(str::to_owned)
                .collect();
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }
}
