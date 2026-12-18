use super::metadata::ServerOrigin;
use super::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};
use url::Url;

pub(crate) fn invalid(p: OAuthPredicate) -> OAuthFailure {
    OAuthFailure::predicate(OAuthOperation::Decode, OAuthStage::Input, p)
}
pub(crate) fn invalid_with_source(
    p: OAuthPredicate,
    field: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> OAuthFailure {
    let mut failure = invalid(p);
    failure.cause.field = Some(field);
    failure.cause.source = Some(std::sync::Arc::new(source));
    failure
}
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);
impl Secret {
    pub fn parse(s: String) -> Result<Self, OAuthFailure> {
        if s.is_empty() || s.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            return Err(invalid(OAuthPredicate::Token));
        }
        Ok(Self(s))
    }
    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct DpopNonce(Secret);
impl DpopNonce {
    pub fn parse(value: String) -> Result<Self, OAuthFailure> {
        if value.is_empty()
            || !value.bytes().all(|byte| {
                byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
            })
        {
            return Err(invalid(OAuthPredicate::Nonce));
        }
        Ok(Self(Secret(value)))
    }
    pub fn text(&self) -> &str {
        self.0.text()
    }
}
impl fmt::Debug for DpopNonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DpopNonce([redacted])")
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct State(Secret);
impl State {
    pub fn parse(s: String) -> Result<Self, OAuthFailure> {
        if s.len() < 32
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(invalid(OAuthPredicate::State));
        }
        Ok(Self(Secret::parse(s)?))
    }
    pub fn text(&self) -> &str {
        self.0.text()
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Verifier(Secret);
impl Verifier {
    pub fn parse(s: String) -> Result<Self, OAuthFailure> {
        if !(43..=128).contains(&s.len())
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err(invalid(OAuthPredicate::Key));
        }
        Ok(Self(Secret::parse(s)?))
    }
    pub fn text(&self) -> &str {
        self.0.text()
    }
}
#[derive(Clone)]
pub(crate) struct PrivateKey(Vec<u8>);
impl PrivateKey {
    pub fn parse(b: Vec<u8>) -> Result<Self, OAuthFailure> {
        runtime::Runtime::restore_key(&b)?;
        Ok(Self(b))
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([redacted])")
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Scopes(BTreeSet<String>);
impl Scopes {
    pub fn parse(items: impl IntoIterator<Item = String>) -> Result<Self, OAuthFailure> {
        let mut set = BTreeSet::new();
        for s in items {
            if s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
                || !set.insert(s)
            {
                return Err(invalid(OAuthPredicate::Scope));
            }
        }
        if !set.contains("atproto") {
            return Err(invalid(OAuthPredicate::Scope));
        }
        Ok(Self(set))
    }
    pub fn text(&self) -> String {
        self.0.iter().cloned().collect::<Vec<_>>().join(" ")
    }
    pub fn list(&self) -> Vec<String> {
        self.0.iter().cloned().collect()
    }
    pub fn includes(&self, other: &Self) -> bool {
        other.0.is_subset(&self.0)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DpopNonceNamespace {
    Authorization,
    Resource,
}
#[derive(Clone)]
pub(crate) struct Nonces(BTreeMap<(ServerOrigin, DpopNonceNamespace), DpopNonce>);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NonceWire {
    pub origin: String,
    pub namespace: DpopNonceNamespace,
    pub value: String,
}
impl Nonces {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }
    pub fn put(&mut self, origin: &ServerOrigin, ns: DpopNonceNamespace, value: DpopNonce) {
        self.0.insert((origin.clone(), ns), value);
    }
    pub(crate) fn get_by_key(&self, key: &super::store::NonceKey) -> Option<&DpopNonce> {
        self.0.iter().find_map(|((origin, ns), nonce)| {
            if *ns == key.namespace()
                && origin.as_url().origin().ascii_serialization() == key.origin()
            {
                Some(nonce)
            } else {
                None
            }
        })
    }
    pub(crate) fn put_by_key(&mut self, key: &super::store::NonceKey, value: DpopNonce) {
        let existing_key = self
            .0
            .keys()
            .find(|(origin, ns)| {
                *ns == key.namespace()
                    && origin.as_url().origin().ascii_serialization() == key.origin()
            })
            .cloned();
        if let Some(existing_key) = existing_key {
            self.0.insert(existing_key, value);
        } else if let Ok(origin) = ServerOrigin::parse(OAuthNetwork::Development, key.origin()) {
            self.0.insert((origin, key.namespace()), value);
        }
    }
    pub(crate) fn iter(
        &self,
    ) -> impl Iterator<Item = (&(ServerOrigin, DpopNonceNamespace), &DpopNonce)> {
        self.0.iter()
    }
    pub fn wire(&self) -> Vec<NonceWire> {
        self.0
            .iter()
            .map(|((origin, namespace), value)| NonceWire {
                origin: origin.as_url().to_string(),
                namespace: *namespace,
                value: value.text().into(),
            })
            .collect()
    }
    pub fn decode(
        network: OAuthNetwork,
        items: Vec<NonceWire>,
        issuer: &ServerOrigin,
        resource: Option<&ServerOrigin>,
    ) -> Result<Self, OAuthFailure> {
        let mut m = Self::new();
        for item in items {
            let origin = ServerOrigin::parse(network, &item.origin)
                .map_err(|cause| invalid_with_source(OAuthPredicate::Nonce, "origin", cause))?;
            let allowed = match item.namespace {
                DpopNonceNamespace::Authorization => Some(issuer),
                DpopNonceNamespace::Resource => resource,
            };
            if allowed != Some(&origin) {
                return Err(invalid(OAuthPredicate::Nonce));
            }
            let tuple = (origin, item.namespace);
            if m.0.insert(tuple, DpopNonce::parse(item.value)?).is_some() {
                return Err(invalid(OAuthPredicate::Duplicate));
            }
        }
        Ok(m)
    }
}
pub(crate) fn endpoint(network: OAuthNetwork, s: &str) -> Result<Url, OAuthFailure> {
    let u = Url::parse(s)
        .map_err(|cause| invalid_with_source(OAuthPredicate::Input, "endpoint", cause))?;
    if !network.permits_url(&u)
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(invalid(OAuthPredicate::Input));
    }
    Ok(u)
}
