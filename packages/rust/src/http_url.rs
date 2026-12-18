// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::error::Error;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpUrlFailureInner {
    Parse(url::ParseError),
    Scheme,
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrlFailure {
    inner: HttpUrlFailureInner,
}

impl HttpUrlFailure {
    pub(crate) fn from_parse(source: url::ParseError) -> Self {
        Self {
            inner: HttpUrlFailureInner::Parse(source),
        }
    }

    fn scheme() -> Self {
        Self {
            inner: HttpUrlFailureInner::Scheme,
        }
    }

    fn host() -> Self {
        Self {
            inner: HttpUrlFailureInner::Host,
        }
    }
}

impl fmt::Display for HttpUrlFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            HttpUrlFailureInner::Parse(err) => err.fmt(f),
            HttpUrlFailureInner::Scheme => {
                f.write_str("URL scheme must be http, https, ws, or wss")
            }
            HttpUrlFailureInner::Host => f.write_str("URL host is required"),
        }
    }
}

impl Error for HttpUrlFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner {
            HttpUrlFailureInner::Parse(err) => Some(err),
            HttpUrlFailureInner::Scheme | HttpUrlFailureInner::Host => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpUrl {
    parsed: url::Url,
}

impl HttpUrl {
    pub fn parse(value: &str) -> Result<Self, HttpUrlFailure> {
        let parsed = url::Url::parse(value).map_err(HttpUrlFailure::from_parse)?;
        if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
            return Err(HttpUrlFailure::scheme());
        }
        if parsed.host_str().is_none() {
            return Err(HttpUrlFailure::host());
        }
        Ok(Self { parsed })
    }

    pub fn as_str(&self) -> &str {
        self.parsed.as_str()
    }

    pub(crate) fn from_url(parsed: url::Url) -> Self {
        Self { parsed }
    }

    pub(crate) fn as_url(&self) -> &url::Url {
        &self.parsed
    }

    pub(crate) fn into_url(self) -> url::Url {
        self.parsed
    }
}

impl fmt::Debug for HttpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.parsed.as_str().fmt(f)
    }
}

impl fmt::Display for HttpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.parsed.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_http_https_ws_and_wss_with_host() {
        for input in [
            "https://pds.example/",
            "http://127.0.0.1:8080/callback",
            "wss://relay.example/",
            "ws://127.0.0.1:2583/",
        ] {
            let parsed = HttpUrl::parse(input).expect("valid http/ws URL");
            assert_eq!(parsed.as_str(), input);
            assert_eq!(parsed.to_string(), input);
        }
    }

    #[test]
    fn parse_rejects_invalid_syntax_scheme_and_missing_host() {
        let syntax = HttpUrl::parse("/relative/path").expect_err("relative URL must fail");
        assert!(syntax.source().is_some());

        let scheme = HttpUrl::parse("ftp://files.example/archive").expect_err("ftp must fail");
        assert!(scheme.source().is_none());

        let host = HttpUrl::parse("http://:8080/path").expect_err("empty host must fail");
        assert!(host.source().is_some() || host.to_string().contains("host"));
    }
}
