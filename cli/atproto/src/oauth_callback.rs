use crate::failure::{CliFailure, SessionFailure};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

pub(crate) fn wait(listener: &TcpListener, timeout: Duration) -> Result<String, CliFailure> {
    wait_with_request_timeout(listener, timeout, Duration::from_secs(5))
}

fn wait_with_request_timeout(
    listener: &TcpListener,
    timeout: Duration,
    request_timeout: Duration,
) -> Result<String, CliFailure> {
    let deadline = Instant::now() + timeout;
    listener.set_nonblocking(true).map_err(io_failure)?;
    loop {
        let available = remaining(deadline, timeout)?;
        match listener.accept() {
            Ok((mut stream, _)) => {
                let request_deadline = deadline.min(Instant::now() + request_timeout);
                let request = match read_request(&mut stream, request_deadline, request_timeout) {
                    Ok(request) => request,
                    Err(_) => continue,
                };
                let query = callback_query(&request);
                let (status, body) = match query {
                    Some(_) => ("200 OK", "<html><body>Authorization received. You may close this window.</body></html>"),
                    None => ("404 Not Found", "Not found"),
                };
                if stream
                    .set_write_timeout(Some(remaining(deadline, timeout)?))
                    .is_err()
                {
                    continue;
                }
                if write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).is_err() {
                    continue;
                }
                if let Some(query) = query {
                    return Ok(query.to_owned());
                }
            }
            Err(failure) if failure.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(available.min(Duration::from_millis(10)));
            }
            Err(failure) => return Err(io_failure(failure)),
        }
    }
}

fn remaining(deadline: Instant, timeout: Duration) -> Result<Duration, CliFailure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| CliFailure::Session(SessionFailure::OAuthCallbackTimeout { timeout }))
}

fn read_request(
    stream: &mut TcpStream,
    deadline: Instant,
    timeout: Duration,
) -> Result<String, CliFailure> {
    let mut bytes = Vec::new();
    while bytes.len() < 8192 {
        stream
            .set_read_timeout(Some(remaining(deadline, timeout)?))
            .map_err(io_failure)?;
        let mut byte = [0];
        match stream.read(&mut byte) {
            Ok(0) => return Err(io_failure(io::Error::from(io::ErrorKind::UnexpectedEof))),
            Ok(_) => bytes.push(byte[0]),
            Err(failure)
                if matches!(
                    failure.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                remaining(deadline, timeout)?;
                continue;
            }
            Err(failure) => return Err(io_failure(failure)),
        }
        if bytes.ends_with(b"\r\n\r\n") {
            return String::from_utf8(bytes)
                .map_err(|error| io_failure(io::Error::new(io::ErrorKind::InvalidData, error)));
        }
    }
    stream
        .set_write_timeout(Some(remaining(deadline, timeout)?))
        .map_err(io_failure)?;
    stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").map_err(io_failure)?;
    Err(io_failure(io::Error::from(io::ErrorKind::InvalidData)))
}

fn callback_query(request: &str) -> Option<&str> {
    let mut fields = request.split("\r\n").next()?.split_whitespace();
    let method = fields.next()?;
    let target = fields.next()?;
    let version = fields.next()?;
    if method != "GET" || !matches!(version, "HTTP/1.0" | "HTTP/1.1") || fields.next().is_some() {
        return None;
    }
    target.strip_prefix("/callback?")
}

fn io_failure(failure: io::Error) -> CliFailure {
    CliFailure::Io {
        operation: "receive OAuth callback",
        target: PathBuf::from("127.0.0.1/callback"),
        kind: failure.kind(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(address: std::net::SocketAddr, bytes: &[u8]) -> String {
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(bytes).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn callback_preserves_query_and_returns_completion_html() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            request(address, b"GET /callback?state=a%2Bb&iss=http%3A%2F%2Flocalhost&code=c HTTP/1.1\r\nHost: localhost\r\n\r\n")
        });
        assert_eq!(
            wait(&listener, Duration::from_secs(2)).unwrap(),
            "state=a%2Bb&iss=http%3A%2F%2Flocalhost&code=c"
        );
        let response = client.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("Authorization received"));
    }

    #[test]
    fn other_paths_return_not_found_and_continue_waiting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            for target in ["/favicon.ico", "/callback/extra?code=a", "/callback"] {
                let response =
                    request(address, format!("GET {target} HTTP/1.1\r\n\r\n").as_bytes());
                assert!(response.starts_with("HTTP/1.1 404 Not Found\r\n"));
            }
            request(
                address,
                b"GET /callback?error=access_denied HTTP/1.1\r\n\r\n",
            )
        });
        assert_eq!(
            wait(&listener, Duration::from_secs(2)).unwrap(),
            "error=access_denied"
        );
        assert!(client.join().unwrap().starts_with("HTTP/1.1 200 OK"));
    }

    #[test]
    fn oversized_headers_are_rejected_and_waiting_continues() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut bytes = b"GET /callback?code=a HTTP/1.1\r\nX-Large: ".to_vec();
            bytes.resize(8192, b'a');
            assert!(request(address, &bytes).starts_with("HTTP/1.1 431"));
            request(address, b"GET /callback?code=valid HTTP/1.1\r\n\r\n")
        });
        assert_eq!(
            wait(&listener, Duration::from_secs(2)).unwrap(),
            "code=valid"
        );
        assert!(client.join().unwrap().starts_with("HTTP/1.1 200 OK"));
    }

    #[test]
    fn partial_request_respects_overall_callback_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        stream.write_all(b"GET /callback?").unwrap();
        assert!(
            matches!(wait_with_request_timeout(&listener, Duration::from_millis(20), Duration::from_secs(5)), Err(CliFailure::Session(SessionFailure::OAuthCallbackTimeout { timeout })) if timeout == Duration::from_millis(20))
        );
    }

    #[test]
    fn idle_and_partial_connections_expire_before_later_callback() {
        for prefix in [b"".as_slice(), b"GET /callback?".as_slice()] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let mut incomplete = TcpStream::connect(address).unwrap();
            incomplete.write_all(prefix).unwrap();
            let client = thread::spawn(move || {
                request(address, b"GET /callback?code=later HTTP/1.1\r\n\r\n")
            });
            assert_eq!(
                wait_with_request_timeout(
                    &listener,
                    Duration::from_secs(2),
                    Duration::from_millis(20)
                )
                .unwrap(),
                "code=later"
            );
            assert!(client.join().unwrap().starts_with("HTTP/1.1 200 OK"));
            drop(incomplete);
        }
    }

    #[test]
    fn early_eof_closes_connection_and_accepts_later_callback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut incomplete = TcpStream::connect(address).unwrap();
        incomplete.write_all(b"GET /callback?").unwrap();
        incomplete.shutdown(std::net::Shutdown::Write).unwrap();
        let client =
            thread::spawn(move || request(address, b"GET /callback?code=later HTTP/1.1\r\n\r\n"));
        assert_eq!(
            wait(&listener, Duration::from_secs(2)).unwrap(),
            "code=later"
        );
        assert!(client.join().unwrap().starts_with("HTTP/1.1 200 OK"));
    }
}
