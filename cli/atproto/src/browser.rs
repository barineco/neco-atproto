use std::{
    io::{self, Write},
    process::Command,
};

pub(crate) fn command_for_os(os: &str) -> &'static str {
    match os {
        "macos" => "open",
        "windows" => "explorer",
        _ => "xdg-open",
    }
}

pub(crate) fn launch(command: &str, url: &str, warnings: &mut impl Write) -> io::Result<()> {
    let result = Command::new(command).arg(url).status();
    match result {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => writeln!(warnings, "could not open browser with {command}: {status}; open the displayed authorization URL manually"),
        Err(failure) => writeln!(warnings, "could not open browser with {command}: {failure}; open the displayed authorization URL manually"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_selects_default_browser_command() {
        assert_eq!(command_for_os("macos"), "open");
        assert_eq!(command_for_os("windows"), "explorer");
        for os in ["linux", "freebsd", "other"] {
            assert_eq!(command_for_os(os), "xdg-open");
        }
    }

    #[test]
    fn launch_failure_warns_and_allows_callback_wait_to_continue() {
        let directory = tempfile::tempdir().unwrap();
        let command = directory.path().join("missing-browser-command");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut warnings = Vec::new();
        launch(
            command.to_str().unwrap(),
            "http://localhost/authorize",
            &mut warnings,
        )
        .unwrap();
        let warnings = String::from_utf8(warnings).unwrap();
        assert!(warnings.contains(command.to_str().unwrap()));
        assert!(warnings.contains("open the displayed authorization URL manually"));
        let client = std::thread::spawn(move || {
            use std::io::Read;
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream
                .write_all(b"GET /callback?code=manual HTTP/1.1\r\n\r\n")
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK"));
        });
        assert_eq!(
            crate::oauth_callback::wait(&listener, std::time::Duration::from_secs(2)).unwrap(),
            "code=manual"
        );
        client.join().unwrap();
    }
}
