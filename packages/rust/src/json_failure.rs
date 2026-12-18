// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::error::Error;
use std::fmt;

#[derive(Debug, Clone)]
enum JsonFailureInner {
    #[cfg(test)]
    Serde(std::sync::Arc<serde_json::Error>),
    Syntax(necoherence::exact_json::JsonSyntaxFailure),
    Utf8(std::str::Utf8Error),
}

#[derive(Debug, Clone)]
pub struct JsonFailure {
    inner: JsonFailureInner,
}

impl JsonFailure {
    #[cfg(test)]
    pub(crate) fn from_serde(source: serde_json::Error) -> Self {
        Self {
            inner: JsonFailureInner::Serde(std::sync::Arc::new(source)),
        }
    }

    pub(crate) fn from_syntax(source: necoherence::exact_json::JsonSyntaxFailure) -> Self {
        Self {
            inner: JsonFailureInner::Syntax(source),
        }
    }

    pub(crate) fn from_utf8(source: std::str::Utf8Error) -> Self {
        Self {
            inner: JsonFailureInner::Utf8(source),
        }
    }
}

impl fmt::Display for JsonFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            #[cfg(test)]
            JsonFailureInner::Serde(err) => err.fmt(f),
            JsonFailureInner::Syntax(err) => err.fmt(f),
            JsonFailureInner::Utf8(err) => err.fmt(f),
        }
    }
}

impl Error for JsonFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner {
            #[cfg(test)]
            JsonFailureInner::Serde(err) => Some(err.as_ref()),
            JsonFailureInner::Syntax(err) => Some(err),
            JsonFailureInner::Utf8(err) => Some(err),
        }
    }
}
