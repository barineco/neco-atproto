use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        io::{AsRawFd, FromRawFd, RawFd},
        process::CommandExt,
    },
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_neco-atproto-pds-cli")
}

fn unused_endpoint() -> String {
    let socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    format!("http://127.0.0.1:{port}")
}

fn running_endpoint(transcript: &str) -> String {
    let rest = transcript
        .split("running on ")
        .nth(1)
        .unwrap_or_else(|| panic!("no running URL in transcript:\n{transcript}"));
    let endpoint = &rest[..rest.find([' ', ';']).expect("running URL ends")];
    assert!(
        endpoint.starts_with("http://127.0.0.1:") && !endpoint.ends_with(":0"),
        "endpoint is not a bound address: {endpoint}"
    );
    endpoint.to_owned()
}

fn declared_endpoint(transcript: &str) -> String {
    let rest = transcript
        .split("declared URL ")
        .nth(1)
        .unwrap_or_else(|| panic!("no declared URL in transcript:\n{transcript}"));
    let endpoint = &rest[..rest.find(';').expect("declared URL ends with ';'")];
    assert!(
        endpoint.starts_with("http://127.0.0.1:") && !endpoint.ends_with(":0"),
        "endpoint is not a bound address: {endpoint}"
    );
    endpoint.to_owned()
}

fn listening_endpoint(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let rest = text.split("listening on ").nth(1)?;
    Some(rest[..rest.find([';', ' '])?].to_owned())
}

fn describe_server(endpoint: &str) -> Result<Vec<u8>, std::io::Error> {
    let authority = endpoint.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(authority)?;
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    stream.write_all(
        format!(
            "GET /xrpc/com.atproto.server.describeServer HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    Ok(response)
}

fn probe_succeeds(endpoint: &str) -> bool {
    describe_server(endpoint).is_ok_and(|response| response.starts_with(b"HTTP/1.1 2"))
}

struct Server {
    child: Child,
    endpoint: String,
    stderr: thread::JoinHandle<Vec<u8>>,
}

fn serve(storage: &[&str]) -> Server {
    serve_with_environment(storage, &[])
}

fn serve_with_environment(storage: &[&str], environment: &[(&str, &str)]) -> Server {
    let mut command = Command::new(binary());
    command
        .args(["serve", "--port", "0"])
        .args(storage)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in environment {
        command.env(name, value);
    }
    let mut child = command.spawn().unwrap();
    let mut pipe = child.stderr.take().unwrap();
    let (ready, bound) = mpsc::channel();
    let stderr = thread::spawn(move || {
        let mut captured = Vec::new();
        let mut chunk = [0u8; 256];
        let mut announced = false;
        while let Ok(read) = pipe.read(&mut chunk) {
            if read == 0 {
                break;
            }
            captured.extend_from_slice(&chunk[..read]);
            if !announced {
                if let Some(endpoint) = listening_endpoint(&captured) {
                    announced = true;
                    let _ = ready.send(endpoint);
                }
            }
        }
        captured
    });
    match bound.recv_timeout(Duration::from_secs(60)) {
        Ok(endpoint) => Server {
            child,
            endpoint,
            stderr,
        },
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "PDS did not report readiness:\n{}",
                String::from_utf8_lossy(&stderr.join().unwrap())
            );
        }
    }
}

fn interrupt(child: &Child) {
    let status = Command::new("/bin/kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

fn stop(mut server: Server) -> Output {
    interrupt(&server.child);
    let status = server.child.wait().unwrap();
    let mut stdout = Vec::new();
    server
        .child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    Output {
        status,
        stdout,
        stderr: server.stderr.join().unwrap(),
    }
}

fn assert_lifecycle(output: &Output, endpoint: &str, storage: &str) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("listening on {endpoint}")),
        "{stderr}"
    );
    assert!(stderr.contains(storage), "{stderr}");
    assert!(stderr.contains("Ctrl-C stops the server"), "{stderr}");
    assert!(stderr.contains("stopped normally"), "{stderr}");
    assert!(!stderr.contains("probe HTTP success"), "{stderr}");
}

const COMMAND_TABLE: &[(&str, bool, bool)] = &[
    ("serve", true, true),
    ("create-account", true, true),
    ("repl", true, false),
    ("completions", true, false),
    ("version", true, true),
    ("help", true, true),
    ("status", false, true),
    ("stop", false, true),
    ("exit", false, true),
];

#[test]
fn help_version_and_completions_are_process_surfaces() {
    let direct_help = Command::new(binary()).arg("--help").output().unwrap();
    assert!(direct_help.status.success());
    let direct_help = String::from_utf8_lossy(&direct_help.stdout);
    assert!(direct_help.contains("Usage:"));
    assert!(direct_help.contains("Running with no command on a terminal starts a REPL"));
    assert!(direct_help.contains("http://127.0.0.1:2583"));
    assert!(!direct_help.contains("http://localhost:2583"));

    let argless_help = Command::new(binary())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(argless_help.status.success());
    assert!(String::from_utf8_lossy(&argless_help.stdout).contains("Usage:"));

    for flag in ["version", "--version", "-V"] {
        let ver = Command::new(binary()).arg(flag).output().unwrap();
        assert!(ver.status.success());
        assert!(String::from_utf8_lossy(&ver.stdout).starts_with("neco-atproto-pds-cli "));
    }

    let repl_help = Command::new(binary())
        .arg("repl")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.as_mut().unwrap().write_all(b"help\nexit\n")?;
            drop(child.stdin.take());
            child.wait_with_output()
        })
        .unwrap();
    assert!(repl_help.status.success());
    let repl_help = format!(
        "{}{}",
        String::from_utf8_lossy(&repl_help.stdout),
        String::from_utf8_lossy(&repl_help.stderr)
    );

    let completions = Command::new(binary())
        .args(["completions", "fish"])
        .output()
        .unwrap();
    assert!(completions.status.success());
    let completions = String::from_utf8_lossy(&completions.stdout);
    let fish_commands = completions
        .lines()
        .find(|line| line.contains("__fish_use_subcommand"))
        .and_then(|line| line.split("-a '").nth(1))
        .and_then(|commands| commands.split('\'').next())
        .expect("Fish subcommand completion table");

    for (command, direct, repl) in COMMAND_TABLE {
        let direct_command_line = format!("neco-atproto-pds-cli {command}");
        assert_eq!(
            direct_help.contains(&direct_command_line),
            *direct,
            "direct help projection for {command}:\n{direct_help}"
        );
        assert_eq!(
            repl_help.lines().any(|line| {
                line.trim_start() == *command
                    || line.trim_start().starts_with(&format!("{command} "))
            }),
            *repl,
            "REPL help projection for {command}:\n{repl_help}"
        );
        assert_eq!(
            fish_commands
                .split_whitespace()
                .any(|entry| entry == *command),
            *direct,
            "Fish completion projection for {command}:\n{completions}"
        );
    }
}

#[test]
fn usage_and_runtime_failures_have_distinct_exit_codes() {
    let usage = Command::new(binary())
        .arg("not-a-command")
        .output()
        .unwrap();
    assert_eq!(usage.status.code(), Some(2));
    let runtime = Command::new(binary())
        .args(["serve", "--port", "not-a-port"])
        .output()
        .unwrap();
    assert_eq!(runtime.status.code(), Some(2));
    let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = occupied.local_addr().unwrap().port();
    let runtime = Command::new(binary())
        .args(["serve", "--port", &port.to_string()])
        .output()
        .unwrap();
    drop(occupied);
    assert_eq!(runtime.status.code(), Some(1));
}

#[test]
fn create_account_without_tld_is_a_usage_failure_before_any_prompt() {
    let direct = Command::new(binary())
        .args(["create-account", "--handle", "tester"])
        .output()
        .unwrap();
    assert_eq!(direct.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&direct.stderr);
    assert!(stderr.contains("TLD suffix"), "{stderr}");
    assert!(stderr.contains("alice.test"), "{stderr}");

    let repl = Command::new(binary())
        .arg("repl")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"create-account --handle tester\nexit\n")?;
            drop(child.stdin.take());
            child.wait_with_output()
        })
        .unwrap();
    assert!(repl.status.success());
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&repl.stdout),
        String::from_utf8_lossy(&repl.stderr)
    );
    assert!(transcript.contains("TLD suffix"), "{transcript}");
    assert!(
        !transcript.contains("Password (input hidden"),
        "{transcript}"
    );
}

#[test]
fn fish_pipe_repl_journey_drains_commands_and_separates_default_from_verbose() {
    let output =
        Command::new(binary())
            .arg("repl")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child.stdin.as_mut().unwrap().write_all(
                    b"serve --memory --port 0\nstatus\nstatus --verbose\nstop\nexit\n",
                )?;
                drop(child.stdin.take());
                child.wait_with_output()
            })
            .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let endpoint = running_endpoint(&stderr);
    assert!(
        stderr.contains(&format!("serve: running on {endpoint} (memory storage)")),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("status: running on {endpoint} (memory storage)")),
        "{stderr}"
    );
    assert_eq!(declared_endpoint(&stderr), endpoint);
    assert!(
        stderr.contains(&format!("status: running; declared URL {endpoint}")),
        "{stderr}"
    );
    assert!(stderr.contains("probe HTTP 200"), "{stderr}");
    assert!(stderr.contains("listener thread alive"), "{stderr}");
    assert!(stderr.contains("stop: stopped normally"));
}

#[test]
fn file_default_and_explicit_data_dir_report_readiness_and_stop() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let child = serve_with_environment(&[], &[("HOME", home.to_str().unwrap())]);
    let endpoint = child.endpoint.clone();
    let output = stop(child);
    assert_lifecycle(&output, &endpoint, "file storage");
    assert!(
        !probe_succeeds(&endpoint),
        "probe remained ready after stop"
    );
    assert!(home
        .join(".local/state/necosystems/neco-atproto/pds")
        .exists());

    let data_dir = root.path().join("explicit");
    let child = serve(&["--data-dir", data_dir.to_str().unwrap()]);
    let endpoint = child.endpoint.clone();
    let output = stop(child);
    assert_lifecycle(
        &output,
        &endpoint,
        &format!("file storage at {}", data_dir.display()),
    );
    assert!(
        !probe_succeeds(&endpoint),
        "probe remained ready after stop"
    );
    assert!(data_dir.exists());
}

#[cfg(unix)]
fn pty_create_account(host: &str, handle: &str) -> (Child, std::fs::File) {
    unsafe {
        let mut master: RawFd = -1;
        let mut slave: RawFd = -1;
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
        let mut attributes: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave, &mut attributes), 0);
        attributes.c_lflag &= !libc::ECHO;
        assert_eq!(libc::tcsetattr(slave, libc::TCSANOW, &attributes), 0);
        let slave_for_child = slave;
        let child = Command::new(binary())
            .args(["create-account", "--handle", handle, "--host", host])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(slave_for_child, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                for fd in 0..=2 {
                    if libc::dup2(slave_for_child, fd) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                libc::close(slave_for_child);
                Ok(())
            })
            .spawn()
            .unwrap();
        libc::close(slave);
        let terminal = std::fs::File::from_raw_fd(master);
        (child, terminal)
    }
}

#[test]
fn create_account_uses_hidden_pty_input_and_keeps_password_private() {
    let server = serve(&["--memory"]);
    let endpoint = server.endpoint.clone();
    let password = "pty-secret-938";
    let (mut account, mut terminal) = pty_create_account(&endpoint, "pty-user.test");
    let mut transcript = Vec::new();
    for _ in 0..10 {
        let ps = Command::new("ps")
            .args(["-ww", "-o", "command=", "-p", &account.id().to_string()])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&ps.stdout).contains(password));
        thread::sleep(Duration::from_millis(25));
    }
    terminal.write_all(password.as_bytes()).unwrap();
    terminal.write_all(b"\n").unwrap();
    let _ = terminal.read_to_end(&mut transcript);
    let status = account.wait().unwrap();
    assert!(status.success(), "{}", String::from_utf8_lossy(&transcript));
    assert!(String::from_utf8_lossy(&transcript)
        .contains("Password (input hidden; Enter submits; Ctrl-C cancels): "));
    assert!(!String::from_utf8_lossy(&transcript).contains(password));
    let final_ps = Command::new("ps")
        .args(["-ww", "-o", "command=", "-p", &account.id().to_string()])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&final_ps.stdout).contains(password));

    let piped_password = "piped-secret-938";
    let piped = Command::new(binary())
        .args([
            "create-account",
            "--handle",
            "piped-user.test",
            "--host",
            &endpoint,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(piped_password.as_bytes())?;
            child.stdin.as_mut().unwrap().write_all(b"\n")?;
            drop(child.stdin.take());
            child.wait_with_output()
        })
        .unwrap();
    assert!(!piped.status.success());
    let piped_transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&piped.stdout),
        String::from_utf8_lossy(&piped.stderr)
    );
    assert!(piped_transcript.contains("password requires an interactive terminal"));
    assert!(!piped_transcript.contains(piped_password));
    let _ = stop(server);
}

fn http(endpoint: &str, path: &str, body: Option<&str>) -> Vec<u8> {
    let authority = endpoint.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(authority).unwrap();
    let (method, body) = body.map_or(("GET", ""), |body| ("POST", body));
    let request = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
}

fn response_body(response: &[u8]) -> &[u8] {
    let body_offset = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP response has a header terminator")
        + 4;
    &response[body_offset..]
}

#[cfg(unix)]
fn pty_repl() -> (Child, std::fs::File) {
    unsafe {
        let mut master: RawFd = -1;
        let mut slave: RawFd = -1;
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
        let mut attributes: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave, &mut attributes), 0);
        attributes.c_lflag &= !libc::ECHO;
        assert_eq!(libc::tcsetattr(slave, libc::TCSANOW, &attributes), 0);
        let child = Command::new(binary())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(slave, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                for fd in 0..=2 {
                    if libc::dup2(slave, fd) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                libc::close(slave);
                Ok(())
            })
            .spawn()
            .unwrap();
        libc::close(slave);
        (child, std::fs::File::from_raw_fd(master))
    }
}

#[cfg(unix)]
fn wait_for_pty_text(terminal: &std::fs::File, transcript: &mut Vec<u8>, text: &[u8]) {
    let flags = unsafe { libc::fcntl(terminal.as_raw_fd(), libc::F_GETFL) };
    assert_ne!(flags, -1, "could not get PTY flags");
    assert_ne!(
        unsafe {
            libc::fcntl(
                terminal.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        -1,
        "could not make PTY nonblocking"
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut buffer = [0; 4096];
    loop {
        match (&*terminal).read(&mut buffer) {
            Ok(0) => panic!(
                "PTY closed before observing {:?}; transcript:\n{}",
                String::from_utf8_lossy(text),
                String::from_utf8_lossy(transcript)
            ),
            Ok(read) => transcript.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    panic!(
                        "timed out waiting for {:?}; transcript:\n{}",
                        String::from_utf8_lossy(text),
                        String::from_utf8_lossy(transcript)
                    );
                }
                thread::yield_now();
            }
            Err(error) => panic!(
                "could not read PTY while waiting for {:?}: {error}; transcript:\n{}",
                String::from_utf8_lossy(text),
                String::from_utf8_lossy(transcript)
            ),
        }
        if transcript.windows(text.len()).any(|window| window == text) {
            return;
        }
    }
}

#[cfg(unix)]
fn wait_for_pty_prompt(terminal: &std::fs::File, transcript: &mut Vec<u8>, prompt_count: usize) {
    let flags = unsafe { libc::fcntl(terminal.as_raw_fd(), libc::F_GETFL) };
    assert_ne!(flags, -1, "could not get PTY flags");
    assert_ne!(
        unsafe {
            libc::fcntl(
                terminal.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        -1,
        "could not make PTY nonblocking"
    );

    let prompt = b"neco-atproto-pds-cli> ";
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut buffer = [0; 4096];
    loop {
        match (&*terminal).read(&mut buffer) {
            Ok(0) => panic!(
                "PTY closed before prompt {prompt_count}; transcript:\n{}",
                String::from_utf8_lossy(transcript)
            ),
            Ok(read) => transcript.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    panic!(
                        "timed out waiting for prompt {prompt_count}; transcript:\n{}",
                        String::from_utf8_lossy(transcript)
                    );
                }
                thread::yield_now();
            }
            Err(error) => panic!(
                "could not read PTY while waiting for prompt {prompt_count}: {error}; transcript:\n{}",
                String::from_utf8_lossy(transcript)
            ),
        }
        if transcript
            .windows(prompt.len())
            .filter(|window| *window == prompt)
            .count()
            >= prompt_count
        {
            return;
        }
    }
}

#[test]
fn repl_rejects_arguments_for_repl_only_commands_and_continues() {
    let output =
        Command::new(binary())
            .arg("repl")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child.stdin.as_mut().unwrap().write_all(
                    b"status garbage\nstop garbage\nhelp now\nexit now\nstatus\nexit\n",
                )?;
                drop(child.stdin.take());
                child.wait_with_output()
            })
            .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("usage: status accepts only optional --verbose (-v)"));
    for command in ["stop", "help", "exit"] {
        assert!(stderr.contains(&format!("usage: {command} accepts no arguments")));
    }
    assert!(stderr.contains("status: stopped"));
}

#[test]
#[cfg(unix)]
fn repl_prompt_returns_after_each_managed_runtime_command() {
    let (mut child, mut terminal) = pty_repl();
    let mut transcript = Vec::new();

    wait_for_pty_prompt(&terminal, &mut transcript, 1);
    terminal.write_all(b"serve --memory --port 0\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 2);
    let rendered = String::from_utf8_lossy(&transcript);
    let endpoint = running_endpoint(&rendered);
    assert!(
        rendered.contains(&format!("serve: running on {endpoint} (memory storage)")),
        "{rendered}"
    );
    assert!(!rendered.contains("declared URL"), "{rendered}");

    terminal.write_all(b"status --verbose\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 3);
    let rendered = String::from_utf8_lossy(&transcript);
    assert!(
        rendered.contains(&format!("status: running; declared URL {endpoint}")),
        "{rendered}"
    );
    assert!(rendered.contains("probe HTTP 200"), "{rendered}");
    assert!(rendered.contains("listener thread alive"), "{rendered}");
    assert!(rendered.contains("memory storage"), "{rendered}");

    terminal.write_all(b"stop\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 4);
    let rendered = String::from_utf8_lossy(&transcript);
    assert!(rendered.contains("stop: stopped normally"), "{rendered}");

    terminal.write_all(b"exit\n").unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "{}", String::from_utf8_lossy(&transcript));
}

#[test]
#[cfg(unix)]
fn repl_manages_pds_and_creates_account_in_the_same_process() {
    let password = "managed-pty-secret";
    let (mut child, mut terminal) = pty_repl();
    terminal
        .write_all(b"serve --memory --port 0\nstatus\ncreate-account --handle managed.test\n")
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    terminal
        .write_all(format!("{password}\nstatus --verbose\nstop\nstatus\nexit\n").as_bytes())
        .unwrap();
    let mut transcript = Vec::new();
    let _ = terminal.read_to_end(&mut transcript);
    let status = child.wait().unwrap();
    let transcript = String::from_utf8_lossy(&transcript);
    assert!(status.success(), "{transcript}");
    let endpoint = running_endpoint(&transcript);
    assert_eq!(
        transcript
            .matches("Password (input hidden; Enter submits; Ctrl-C cancels): ")
            .count(),
        1
    );
    assert!(!transcript.contains(password));
    assert!(transcript.contains("\"handle\":\"managed.test\""));
    assert!(
        transcript.contains(&format!("serve: running on {endpoint} (memory storage)")),
        "{transcript}"
    );
    assert!(
        transcript.contains(&format!("status: running; declared URL {endpoint}")),
        "{transcript}"
    );
    assert!(transcript.contains("probe HTTP 200"), "{transcript}");
    assert!(transcript.contains("stop: stopped normally"));
    assert!(transcript.contains("status: stopped"));
}

#[test]
#[cfg(unix)]
fn repl_preserves_explicit_account_host_over_managed_endpoint() {
    let explicit = serve(&["--memory"]);
    let explicit_endpoint = explicit.endpoint.clone();
    let password = "explicit-host-secret";
    let (mut child, mut terminal) = pty_repl();
    let mut transcript = Vec::new();
    wait_for_pty_prompt(&terminal, &mut transcript, 1);
    terminal.write_all(format!("serve --memory --port 0\ncreate-account --handle explicit.test --host {explicit_endpoint}\n").as_bytes()).unwrap();
    wait_for_pty_text(
        &terminal,
        &mut transcript,
        b"Password (input hidden; Enter submits; Ctrl-C cancels): ",
    );
    terminal
        .write_all(format!("{password}\n").as_bytes())
        .unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 3);
    let rendered = String::from_utf8_lossy(&transcript);
    assert!(!rendered.contains(password));
    let managed_endpoint = running_endpoint(&rendered);
    assert_ne!(managed_endpoint, explicit_endpoint);
    assert!(
        rendered.contains(&format!(
            "serve: running on {managed_endpoint} (memory storage)"
        )),
        "{rendered}"
    );
    terminal.write_all(b"stop\nexit\n").unwrap();
    let _ = terminal.read_to_end(&mut transcript);
    assert!(child.wait().unwrap().success());
    let rendered = String::from_utf8_lossy(&transcript);
    let json_start = rendered.find("{\"did\"").expect("account JSON starts");
    let json_end = rendered[json_start..]
        .find('}')
        .map(|offset| json_start + offset + 1)
        .expect("account JSON ends");
    let did = serde_json::from_str::<serde_json::Value>(&rendered[json_start..json_end]).unwrap()
        ["did"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(describe_repo(&explicit_endpoint, &did).starts_with(b"HTTP/1.1 2"));
    let explicit_output = stop(explicit);
    assert_lifecycle(&explicit_output, &explicit_endpoint, "memory storage");
    assert!(
        !probe_succeeds(&explicit_endpoint),
        "probe remained ready after stop"
    );
}

#[test]
#[cfg(unix)]
fn repl_ctrl_c_keeps_managed_pds_available() {
    let (mut child, mut terminal) = pty_repl();
    let mut transcript = Vec::new();
    wait_for_pty_prompt(&terminal, &mut transcript, 1);
    terminal.write_all(b"serve --memory --port 0\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 2);
    interrupt(&child);
    wait_for_pty_prompt(&terminal, &mut transcript, 3);
    assert!(transcript
        .windows(b"input: cancelled by Ctrl-C".len())
        .any(|window| window == b"input: cancelled by Ctrl-C"));
    terminal.write_all(b"status --verbose\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 4);
    terminal.write_all(b"stop\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 5);
    terminal.write_all(b"exit\n").unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "{}", String::from_utf8_lossy(&transcript));
    let transcript = String::from_utf8_lossy(&transcript);
    let endpoint = declared_endpoint(&transcript);
    assert!(
        transcript.contains("input: cancelled by Ctrl-C"),
        "{transcript}"
    );
    assert!(
        transcript.contains(&format!("status: running; declared URL {endpoint}")),
        "{transcript}"
    );
    assert!(transcript.contains("probe HTTP 200"), "{transcript}");
    assert!(transcript.contains("stop: stopped normally"));
}

#[test]
#[cfg(unix)]
fn repl_secret_ctrl_c_returns_to_managed_runtime() {
    let (mut child, mut terminal) = pty_repl();
    let mut transcript = Vec::new();
    wait_for_pty_prompt(&terminal, &mut transcript, 1);
    terminal
        .write_all(b"serve --memory --port 0\ncreate-account --handle cancelled.test\n")
        .unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 2);
    wait_for_pty_text(
        &terminal,
        &mut transcript,
        b"Password (input hidden; Enter submits; Ctrl-C cancels): ",
    );
    interrupt(&child);
    wait_for_pty_prompt(&terminal, &mut transcript, 3);
    assert!(transcript
        .windows(b"account creation cancelled by Ctrl-C".len())
        .any(|window| window == b"account creation cancelled by Ctrl-C"));
    terminal.write_all(b"status --verbose\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 4);
    terminal.write_all(b"stop\n").unwrap();
    wait_for_pty_prompt(&terminal, &mut transcript, 5);
    terminal.write_all(b"exit\n").unwrap();
    assert!(child.wait().unwrap().success());
    let transcript = String::from_utf8_lossy(&transcript);
    let endpoint = declared_endpoint(&transcript);
    assert!(
        transcript.contains("account creation cancelled by Ctrl-C"),
        "{transcript}"
    );
    assert!(
        transcript.contains(&format!("status: running; declared URL {endpoint}")),
        "{transcript}"
    );
    assert!(transcript.contains("probe HTTP 200"), "{transcript}");
    assert!(
        transcript.contains("stop: stopped normally"),
        "{transcript}"
    );
}

#[test]
fn refused_account_connection_explains_endpoint_and_start_command() {
    let endpoint = unused_endpoint();
    let (mut account, mut terminal) = pty_create_account(&endpoint, "missing.test");
    terminal.write_all(b"not-a-secret\n").unwrap();
    let mut transcript = Vec::new();
    let _ = terminal.read_to_end(&mut transcript);
    assert!(!account.wait().unwrap().success());
    let transcript = String::from_utf8_lossy(&transcript);
    assert!(transcript.contains(&endpoint));
    assert!(transcript.contains("PDS") || transcript.contains("connection"));
    assert!(transcript.contains("serve"));
}

fn create_account(endpoint: &str, handle: &str) -> String {
    let account = http(
        endpoint,
        "/xrpc/com.atproto.server.createAccount",
        Some(&format!(r#"{{"handle":"{handle}","password":"secret"}}"#)),
    );
    assert!(
        account.starts_with(b"HTTP/1.1 2"),
        "{}",
        String::from_utf8_lossy(&account)
    );
    serde_json::from_slice::<serde_json::Value>(response_body(&account)).unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn describe_repo(endpoint: &str, did: &str) -> Vec<u8> {
    http(
        endpoint,
        &format!("/xrpc/com.atproto.repo.describeRepo?repo={did}"),
        None,
    )
}

#[test]
fn pds_operations_are_available_and_memory_does_not_create_state_directory() {
    let root = tempfile::tempdir().unwrap();
    let state_home = root.path().join("state-home");
    let state_home_text = state_home.to_str().unwrap();
    let data_dir = state_home.join("necosystems/neco-atproto/pds");
    let child = serve_with_environment(&["--memory"], &[("XDG_STATE_HOME", state_home_text)]);
    let endpoint = child.endpoint.clone();
    assert!(
        http(&endpoint, "/xrpc/com.atproto.server.describeServer", None).starts_with(b"HTTP/1.1 2")
    );
    let did = create_account(&endpoint, "operation.test");
    let repository = describe_repo(&endpoint, &did);
    assert!(repository.starts_with(b"HTTP/1.1 2"));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(response_body(&repository)).unwrap()["did"],
        did
    );
    let output = stop(child);
    assert_lifecycle(&output, &endpoint, "memory storage");
    assert!(!data_dir.exists());
}

#[test]
fn file_storage_preserves_account_and_memory_discards_account_across_restart() {
    let root = tempfile::tempdir().unwrap();
    let data_dir = root.path().join("file-state");
    let child = serve(&["--data-dir", data_dir.to_str().unwrap()]);
    let endpoint = child.endpoint.clone();
    let file_did = create_account(&endpoint, "persist.test");
    let _ = stop(child);

    let child = serve(&["--data-dir", data_dir.to_str().unwrap()]);
    let endpoint = child.endpoint.clone();
    let repository = describe_repo(&endpoint, &file_did);
    assert!(repository.starts_with(b"HTTP/1.1 2"));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(response_body(&repository)).unwrap()["did"],
        file_did
    );
    let _ = stop(child);

    let child = serve(&["--memory"]);
    let endpoint = child.endpoint.clone();
    let memory_did = create_account(&endpoint, "temporary.test");
    assert!(describe_repo(&endpoint, &memory_did).starts_with(b"HTTP/1.1 2"));
    let _ = stop(child);

    let child = serve(&["--memory"]);
    let endpoint = child.endpoint.clone();
    let repository = describe_repo(&endpoint, &memory_did);
    assert!(
        repository.starts_with(b"HTTP/1.1 4"),
        "{}",
        String::from_utf8_lossy(&repository)
    );
    let _ = stop(child);
}
