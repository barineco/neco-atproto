use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn invoke(directory: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"))
        .args(arguments)
        .env("XDG_CONFIG_HOME", directory)
        .env("XDG_STATE_HOME", directory)
        .output()
        .unwrap()
}

#[test]
fn missing_sessions_identify_the_command_file_and_login_actions() {
    let directory = tempfile::tempdir().unwrap();
    for arguments in [
        &["whoami"][..],
        &["profile"],
        &["post", "x"],
        &["logout"],
        &["timeline"],
        &["notifications"],
        &["thread", "at://did:plc:account/app.bsky.feed.post/key"],
    ] {
        let output = invoke(directory.path(), arguments);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(stderr(&output), format!(
            "not logged in: {} requires an active account\nsession file: {}\nlog in with: neco-atproto-cli login HANDLE or neco-atproto-cli login app-password IDENTIFIER\n",
            arguments[0],
            directory.path().join("necosystems/neco-atproto/cli/active.json").display()
        ));
    }
}

#[test]
fn usage_failures_explain_the_reason_and_show_the_command_syntax() {
    let directory = tempfile::tempdir().unwrap();
    for arguments in [
        &["login", "not a handle"][..],
        &["thread", "notaurl"],
        &["timeline", "--limit", "0"],
        &["post"],
        &["bogus"],
        &["profile", "not an actor"],
        &["notifications", "--limit", "0"],
        &["help", "bogus"],
        &["version", "extra"],
        &["config"],
        &["whoami", "extra"],
        &["logout", "extra"],
        &["login", "app-password", "not a handle"],
        &["login", "app-password", "did:invalid"],
    ] {
        let output = invoke(directory.path(), arguments);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let text = stderr(&output);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(
            lines[0].starts_with(&format!("{}: ", arguments[0])),
            "{text}"
        );
        let syntax = neco_atproto_cli::command::find(arguments[0])
            .map_or("help [COMMAND]", |command| command.syntax);
        assert_eq!(lines[1], format!("usage: neco-atproto-cli {syntax}"));
        for forbidden in ["{", "HandleError", "AtUri:"] {
            assert!(!text.contains(forbidden), "{text}");
        }
    }
}

#[test]
fn invalid_config_keys_and_urls_show_reasons_and_usage() {
    let directory = tempfile::tempdir().unwrap();
    for arguments in [
        &["config", "set", "pds-endpoint", "not-a-url"][..],
        &["config", "get", "unknown-key"],
    ] {
        let output = invoke(directory.path(), arguments);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let text = stderr(&output);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].starts_with("config: "), "{text}");
        assert_eq!(
            lines[1],
            "usage: neco-atproto-cli config get KEY | config set KEY VALUE | config unset KEY | config list | config path"
        );
        assert!(!text.contains('{'), "{text}");
        assert!(!text.contains("XrpcFailure"), "{text}");
    }
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

#[test]
fn help_and_version_report_the_command_table_and_build_identity() {
    let directory = tempfile::tempdir().unwrap();
    let output = invoke(directory.path(), &["help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    for syntax in ["help [COMMAND]", "version", "config get KEY"] {
        assert!(stdout(&output).contains(syntax));
    }
    let output = invoke(directory.path(), &["help", "config"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("config set KEY VALUE"));
    let output = invoke(directory.path(), &["version"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert_eq!(
        stdout(&output),
        format!(
            "neco-atproto-cli {} source_revision={}\n",
            env!("CARGO_PKG_VERSION"),
            option_env!("NECO_ATPROTO_SOURCE_REVISION").unwrap_or("unknown")
        )
    );
}

#[test]
fn setting_endpoints_preserves_normalized_origins_across_processes() {
    for (key, default) in [
        ("appview-endpoint", "https://public.api.bsky.app"),
        ("pds-endpoint", "https://bsky.social"),
        ("plc-directory", "https://plc.directory"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let output = invoke(directory.path(), &["config", "get", key]);
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(stdout(&output), format!("{key}={default} source=default\n"));
        assert!(output.stderr.is_empty());
        for (input, origin) in [
            (default.to_owned(), default.to_owned()),
            (
                "https://EXAMPLE.com:443/".to_owned(),
                "https://example.com".to_owned(),
            ),
            (
                "http://localhost:2583/".to_owned(),
                "http://localhost:2583".to_owned(),
            ),
        ] {
            let expected = format!("{key}={origin} source=file\n");
            let output = invoke(directory.path(), &["config", "set", key, &input]);
            assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
            assert_eq!(stdout(&output), expected);
            assert!(output.stderr.is_empty());
            let output = invoke(directory.path(), &["config", "get", key]);
            assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
            assert_eq!(stdout(&output), expected);
            assert!(output.stderr.is_empty());
            let path = directory
                .path()
                .join("necosystems/neco-atproto/config.json");
            let saved: serde_json::Value =
                serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            assert_eq!(saved, serde_json::json!({key: origin}));
        }
    }
}

#[test]
fn reading_saved_endpoint_urls_displays_normalized_origins() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join("necosystems/neco-atproto/config.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "appview-endpoint": "https://public.api.bsky.app/",
            "pds-endpoint": "https://bsky.social/",
            "plc-directory": "https://plc.directory/",
        }))
        .unwrap(),
    )
    .unwrap();
    for (key, origin) in [
        ("appview-endpoint", "https://public.api.bsky.app"),
        ("pds-endpoint", "https://bsky.social"),
        ("plc-directory", "https://plc.directory"),
    ] {
        let output = invoke(directory.path(), &["config", "get", key]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(stdout(&output), format!("{key}={origin} source=file\n"));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn invalid_urls_preserve_the_rejected_value_and_leave_configuration_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let output = invoke(
        directory.path(),
        &["config", "set", "pds-endpoint", "not-a-url"],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("not-a-url"));
    assert!(stderr(&output).contains("pds-endpoint"));
    assert!(!directory
        .path()
        .join("necosystems/neco-atproto/config.json")
        .exists());
    let output = invoke(directory.path(), &["config", "get", "pds-endpoint"]);
    assert_eq!(
        stdout(&output),
        "pds-endpoint=https://bsky.social source=default\n"
    );
}

#[test]
fn unknown_commands_and_invalid_argument_counts_are_usage_failures() {
    let directory = tempfile::tempdir().unwrap();
    for arguments in [
        &["unknown"][..],
        &["version", "extra"],
        &["config", "set", "pds-endpoint"],
    ] {
        let output = invoke(directory.path(), arguments);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn config_path_uses_xdg_and_home_and_invalid_files_are_reported() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join("necosystems/neco-atproto/config.json");
    let output = invoke(directory.path(), &["config", "path"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{}\n", path.display()));
    let output = Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"))
        .args(["config", "path"])
        .env_remove("XDG_CONFIG_HOME")
        .env("HOME", directory.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        format!(
            "{}\n",
            directory
                .path()
                .join(".config/necosystems/neco-atproto/config.json")
                .display()
        )
    );
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    for bytes in [
        b"{\"unknown\":\"https://example.com\"}".as_slice(),
        b"[]",
        b"{",
        b"{\"pds-endpoint\":1}",
    ] {
        fs::write(&path, bytes).unwrap();
        let output = invoke(directory.path(), &["config", "get", "pds-endpoint"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(stderr(&output).contains(&path.display().to_string()));
    }
}

#[test]
fn unknown_keys_and_io_failures_are_reported_on_stderr() {
    let directory = tempfile::tempdir().unwrap();
    let output = invoke(directory.path(), &["config", "get", "unknown-key"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("unknown-key"));
    let blocked = directory.path().join("blocked");
    fs::write(&blocked, b"file").unwrap();
    let output = invoke(
        &blocked,
        &["config", "set", "pds-endpoint", "https://example.com"],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("blocked"));
}

#[cfg(unix)]
struct DirectoryPermissionGuard {
    path: std::path::PathBuf,
    restore: fs::Permissions,
}

#[cfg(unix)]
impl Drop for DirectoryPermissionGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, self.restore.clone());
    }
}

#[cfg(unix)]
fn readonly_directory_denies_writes() -> bool {
    use std::os::unix::fs::PermissionsExt;

    let probe = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(_) => return false,
    };
    if fs::set_permissions(probe.path(), fs::Permissions::from_mode(0o555)).is_err() {
        return false;
    }
    let denied = fs::File::create(probe.path().join("probe")).is_err();
    let _ = fs::set_permissions(probe.path(), fs::Permissions::from_mode(0o700));
    denied
}

#[cfg(unix)]
#[test]
fn failed_config_save_preserves_existing_file_and_leaves_no_temporary_file() {
    use std::os::unix::fs::PermissionsExt;

    if !readonly_directory_denies_writes() {
        return;
    }

    let directory = tempfile::tempdir().unwrap();
    let output = invoke(
        directory.path(),
        &["config", "set", "pds-endpoint", "https://bsky.social"],
    );
    assert_eq!(output.status.code(), Some(0));
    let path = directory
        .path()
        .join("necosystems/neco-atproto/config.json");
    let original = fs::read(&path).unwrap();
    let parent = path.parent().unwrap();
    let permissions = fs::metadata(parent).unwrap().permissions();
    let output = {
        let _guard = DirectoryPermissionGuard {
            path: parent.to_path_buf(),
            restore: permissions,
        };
        fs::set_permissions(parent, fs::Permissions::from_mode(0o555)).unwrap();
        Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"))
            .args(["config", "set", "pds-endpoint", "https://example.com"])
            .env("XDG_CONFIG_HOME", directory.path())
            .output()
    };
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("create temporary config file"));
    assert_eq!(fs::read(&path).unwrap(), original);
    let entries: Vec<_> = fs::read_dir(parent)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries, vec![path]);
    let output = invoke(directory.path(), &["config", "get", "pds-endpoint"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        "pds-endpoint=https://bsky.social source=file\n"
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_os_argument_is_a_usage_failure_with_position_and_lossy_value() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let directory = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"))
        .arg("config")
        .arg("get")
        .arg(OsString::from_vec(vec![0xff]))
        .env("XDG_CONFIG_HOME", directory.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("argument 3 is not valid UTF-8"));
    assert!(stderr(&output).contains('\u{fffd}'));
    assert!(!stderr(&output).contains("panicked"));
}

#[test]
fn standard_flags_subcommand_help_config_list_unset_and_repl_work() {
    use std::io::Write;
    use std::process::Stdio;

    let directory = tempfile::tempdir().unwrap();
    for flag in ["--help", "-h"] {
        let output = invoke(directory.path(), &[flag]);
        assert_eq!(output.status.code(), Some(0));
        assert!(stdout(&output).contains("Usage: neco-atproto-cli COMMAND"));
    }
    for flag in ["--version", "-V"] {
        let output = invoke(directory.path(), &[flag]);
        assert_eq!(output.status.code(), Some(0));
        assert!(stdout(&output).starts_with("neco-atproto-cli "));
    }
    let output = invoke(directory.path(), &["post", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("post [--yes|-y] [--] TEXT"));
    assert!(output.stderr.is_empty());

    let output = invoke(directory.path(), &["config", "list"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("confirm-post=true source=default"));

    let output = invoke(
        directory.path(),
        &["config", "set", "confirm-post", "false"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), "confirm-post=false source=file\n");

    let output = invoke(directory.path(), &["config", "unset", "confirm-post"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), "confirm-post=true source=default\n");

    let output = invoke(directory.path(), &[]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("Usage: neco-atproto-cli COMMAND"));

    let mut child = Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"))
        .arg("repl")
        .env("XDG_CONFIG_HOME", directory.path())
        .env("XDG_STATE_HOME", directory.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"config get confirm-post\npost --help\nexit\n")
        .unwrap();
    drop(child.stdin.take());
    let repl_out = child.wait_with_output().unwrap();
    assert_eq!(repl_out.status.code(), Some(0), "{}", stderr(&repl_out));
    assert!(stdout(&repl_out).contains("confirm-post=true source=default"));
    assert!(stdout(&repl_out).contains("post [--yes|-y] [--] TEXT"));
}

#[test]
fn offline_logout_prompts_and_force_removes_local_session() {
    use neco_atproto::credentials::StoredSession;
    use neco_atproto::oauth::{slot::Occupant, OAuthSessionStore};
    use std::io::Write;
    use std::net::TcpListener;
    use std::process::Stdio;

    let directory = tempfile::tempdir().unwrap();
    let unused_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let endpoint = format!("http://127.0.0.1:{unused_port}");
    let _ = invoke(
        directory.path(),
        &["config", "set", "pds-endpoint", &endpoint],
    );

    let mut store = neco_atproto_cli::session_store::FileSessionStore::new(
        directory.path().join("necosystems/neco-atproto/cli"),
    );
    let session = StoredSession::bearer(
        neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
        neco_atproto::HttpUrl::parse(&endpoint).unwrap(),
        "access-secret".into(),
        Some("refresh-secret".into()),
    )
    .unwrap();
    let rev = store.read_active().unwrap().revision;
    let _rev = store
        .replace_active(rev, Occupant::Session(session.clone()))
        .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"))
        .arg("logout")
        .env("XDG_CONFIG_HOME", directory.path())
        .env("XDG_STATE_HOME", directory.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    drop(child.stdin.take());
    let declined = child.wait_with_output().unwrap();
    assert_eq!(declined.status.code(), Some(1));
    assert!(stderr(&declined).contains("Remove local session anyway? [y/N]:"));
    assert!(matches!(
        store.read_active().unwrap().value,
        Occupant::Session(_)
    ));

    let second_without_force = invoke(directory.path(), &["logout"]);
    assert_eq!(second_without_force.status.code(), Some(1));
    assert!(stderr(&second_without_force).contains("refresh_consumed"));

    let forced_after_consumed = invoke(directory.path(), &["logout", "--force"]);
    assert_eq!(
        forced_after_consumed.status.code(),
        Some(0),
        "{}",
        stderr(&forced_after_consumed)
    );
    assert_eq!(stdout(&forced_after_consumed), "logged out locally\n");
    assert!(matches!(
        store.read_active().unwrap().value,
        Occupant::Vacant
    ));

    let rev = store.read_active().unwrap().revision;
    store
        .replace_active(rev, Occupant::Session(session.clone()))
        .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"))
        .arg("logout")
        .env("XDG_CONFIG_HOME", directory.path())
        .env("XDG_STATE_HOME", directory.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"y\n").unwrap();
    drop(child.stdin.take());
    let confirmed = child.wait_with_output().unwrap();
    assert_eq!(confirmed.status.code(), Some(0), "{}", stderr(&confirmed));
    assert_eq!(stdout(&confirmed), "logged out locally\n");
    assert!(matches!(
        store.read_active().unwrap().value,
        Occupant::Vacant
    ));

    let rev = store.read_active().unwrap().revision;
    store
        .replace_active(rev, Occupant::Session(session))
        .unwrap();
    let forced = invoke(directory.path(), &["logout", "--force"]);
    assert_eq!(forced.status.code(), Some(0), "{}", stderr(&forced));
    assert_eq!(stdout(&forced), "logged out locally\n");
    assert!(matches!(
        store.read_active().unwrap().value,
        Occupant::Vacant
    ));
}
