use crate::http_url::HttpUrl;
use crate::oauth::{
    self,
    metadata::ServerOrigin,
    slot::{Occupant, SessionRevision, Versioned},
    values::{PrivateKey, Scopes, Secret},
    OAuthClient, OAuthFailure, OAuthFailureKind, OAuthNetwork, OAuthStoredBytes,
};
use neco_atproto_core::Did;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSessionBinding {
    did: Did,
    resource: neco_atproto_xrpc::XrpcOrigin,
    resource_url: HttpUrl,
}

impl StoredSessionBinding {
    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn resource(&self) -> &HttpUrl {
        &self.resource_url
    }

    pub(crate) fn resource_url(&self) -> &url::Url {
        self.resource.as_url()
    }

    pub(crate) fn new(did: Did, resource: neco_atproto_xrpc::XrpcOrigin) -> Self {
        let resource_url = HttpUrl::from_url(resource.as_url().clone());
        Self {
            did,
            resource,
            resource_url,
        }
    }
}

#[derive(Clone)]
pub struct BearerCredential {
    pub(crate) access: Secret,
    pub(crate) refresh: RefreshState,
}

#[derive(Clone)]
pub struct OAuthDpopCredential {
    pub(crate) network: OAuthNetwork,
    pub(crate) issuer: ServerOrigin,
    pub(crate) client: OAuthClient,
    pub(crate) scope: Scopes,
    pub(crate) key: PrivateKey,
    pub(crate) access: Secret,
    pub(crate) refresh: RefreshState,
}

#[derive(Clone, PartialEq, Eq)]
pub enum RefreshState {
    Unavailable,
    Available(Secret),
    Consumed,
}

impl fmt::Debug for RefreshState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("RefreshState::Unavailable"),
            Self::Available(_) => f.write_str("RefreshState::Available([redacted])"),
            Self::Consumed => f.write_str("RefreshState::Consumed"),
        }
    }
}

#[derive(Clone)]
pub enum SessionCredential {
    Bearer(BearerCredential),
    OAuthDpop(OAuthDpopCredential),
}

impl SessionCredential {
    pub fn auth_scheme(&self) -> &'static str {
        match self {
            Self::Bearer(_) => "Bearer",
            Self::OAuthDpop(_) => "DPoP",
        }
    }
}

#[derive(Clone, Debug)]
pub enum StoredSessionFailure {
    SchemaVersion { found: u8, expected: u8 },
    OAuth(OAuthFailure),
}

impl StoredSessionFailure {
    pub fn kind(&self) -> OAuthFailureKind {
        match self {
            Self::SchemaVersion { .. } => {
                OAuthFailureKind::Predicate(oauth::OAuthPredicate::Schema)
            }
            Self::OAuth(failure) => failure.kind,
        }
    }

    pub fn into_oauth(self) -> OAuthFailure {
        match self {
            Self::SchemaVersion { .. } => decode_failure_for("schema"),
            Self::OAuth(failure) => failure,
        }
    }
}

impl fmt::Display for StoredSessionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported session schema version {found} (expected {expected})"
                )
            }
            Self::OAuth(failure) => failure.fmt(f),
        }
    }
}

impl std::error::Error for StoredSessionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SchemaVersion { .. } => None,
            Self::OAuth(failure) => Some(failure),
        }
    }
}

#[derive(Clone)]
pub struct StoredSession {
    pub(crate) binding: StoredSessionBinding,
    pub(crate) credential: SessionCredential,
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSession")
            .field("binding", &self.binding)
            .field("scheme", &self.credential.auth_scheme())
            .finish()
    }
}

impl fmt::Debug for SessionCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.auth_scheme())
    }
}

impl StoredSession {
    pub fn bearer(
        did: Did,
        resource: HttpUrl,
        access: String,
        refresh: Option<String>,
    ) -> Result<Self, OAuthFailure> {
        let refresh = match refresh {
            Some(token) => RefreshState::Available(Secret::parse(token)?),
            None => RefreshState::Unavailable,
        };
        Self::bearer_with_refresh_state(did, resource, access, refresh)
    }

    pub fn bearer_with_refresh_state(
        did: Did,
        resource: HttpUrl,
        access: String,
        refresh: RefreshState,
    ) -> Result<Self, OAuthFailure> {
        Ok(Self {
            binding: StoredSessionBinding::new(
                did,
                neco_atproto_xrpc::XrpcOrigin::parse(resource.as_str()).map_err(|cause| {
                    oauth::values::invalid_with_source(
                        oauth::OAuthPredicate::Resource,
                        "resource",
                        cause,
                    )
                })?,
            ),
            credential: SessionCredential::Bearer(BearerCredential {
                access: Secret::parse(access)?,
                refresh,
            }),
        })
    }

    pub(crate) fn bearer_with_refresh_credential(
        did: Did,
        resource: HttpUrl,
        access: String,
        refresh: Option<crate::refresh_exchange::RefreshCredential>,
    ) -> Result<Self, OAuthFailure> {
        let refresh = match refresh {
            Some(cred) => RefreshState::Available(cred.into_stored_secret()?),
            None => RefreshState::Unavailable,
        };
        Self::bearer_with_refresh_state(did, resource, access, refresh)
    }

    pub(crate) fn bearer_refresh_credential(
        &self,
    ) -> Option<crate::refresh_exchange::RefreshCredential> {
        match &self.credential {
            SessionCredential::Bearer(bearer) => match &bearer.refresh {
                RefreshState::Available(secret) => {
                    Some(crate::refresh_exchange::RefreshCredential::from_stored_secret(secret))
                }
                RefreshState::Unavailable | RefreshState::Consumed => None,
            },
            SessionCredential::OAuthDpop(_) => None,
        }
    }

    pub(crate) fn bearer_access_jwt(&self) -> Option<&str> {
        match &self.credential {
            SessionCredential::Bearer(bearer) => Some(bearer.access.text()),
            SessionCredential::OAuthDpop(_) => None,
        }
    }

    pub(crate) fn access_jwt(&self) -> &str {
        match &self.credential {
            SessionCredential::Bearer(bearer) => bearer.access.text(),
            SessionCredential::OAuthDpop(oauth) => oauth.access.text(),
        }
    }

    pub fn refresh_state(&self) -> &RefreshState {
        match &self.credential {
            SessionCredential::Bearer(bearer) => &bearer.refresh,
            SessionCredential::OAuthDpop(oauth) => &oauth.refresh,
        }
    }

    pub fn with_consumed_refresh(&self) -> Option<Self> {
        if !matches!(self.refresh_state(), RefreshState::Available(_)) {
            return None;
        }
        let mut next = self.clone();
        match &mut next.credential {
            SessionCredential::Bearer(bearer) => bearer.refresh = RefreshState::Consumed,
            SessionCredential::OAuthDpop(oauth) => oauth.refresh = RefreshState::Consumed,
        }
        Some(next)
    }

    pub fn binding(&self) -> &StoredSessionBinding {
        &self.binding
    }

    pub fn credential(&self) -> &SessionCredential {
        &self.credential
    }

    pub fn encode(&self) -> Result<OAuthStoredBytes, OAuthFailure> {
        Self::encode_record(SessionRevision::ABSENT, &Occupant::Session(self.clone()))
    }

    pub fn encode_record(
        revision: SessionRevision,
        occupant: &Occupant,
    ) -> Result<OAuthStoredBytes, OAuthFailure> {
        let session = match occupant {
            Occupant::Vacant => None,
            Occupant::Session(session) => Some(SessionWire {
                did: session.binding.did.as_str().into(),
                resource: session.binding.resource.as_url().to_string(),
                credential: match &session.credential {
                    SessionCredential::Bearer(b) => CredentialWire::Bearer {
                        access: b.access.text().into(),
                        refresh: refresh_to_wire(&b.refresh),
                    },
                    SessionCredential::OAuthDpop(d) => CredentialWire::OAuthDpop {
                        network: d.network,
                        issuer: d.issuer.as_url().to_string(),
                        client_id: d.client.id().to_string(),
                        redirect_uri: d.client.redirect().to_string(),
                        scope: d.scope.list(),
                        key: neco_base64::encode_url(d.key.bytes()),
                        access: d.access.text().into(),
                        refresh: refresh_to_wire(&d.refresh),
                    },
                },
            }),
        };
        let wire = ActiveWire {
            schema: 2,
            epoch: revision.epoch_hex(),
            revision: revision.revision,
            session,
        };
        let b = serde_json::to_vec(&wire)
            .map_err(|cause| decode_failure_with_source("credential", cause))?;
        OAuthStoredBytes::from_bytes(b)
            .map_err(|cause| decode_failure_with_source("stored_bytes", cause))
    }

    pub fn decode(
        network: OAuthNetwork,
        bytes: &OAuthStoredBytes,
    ) -> Result<Self, StoredSessionFailure> {
        let record = Self::decode_record(network, bytes)?;
        match record.value {
            Occupant::Session(session) => Ok(session),
            Occupant::Vacant => Err(StoredSessionFailure::OAuth(decode_failure_for("session"))),
        }
    }

    pub fn decode_record(
        network: OAuthNetwork,
        bytes: &OAuthStoredBytes,
    ) -> Result<Versioned<Occupant>, StoredSessionFailure> {
        decode_active_record(Some(network), bytes.as_bytes())
    }

    pub fn decode_record_any_network(
        bytes: &OAuthStoredBytes,
    ) -> Result<Versioned<Occupant>, StoredSessionFailure> {
        decode_active_record(None, bytes.as_bytes())
    }
}

fn decode_active_record(
    expected_network: Option<OAuthNetwork>,
    bytes: &[u8],
) -> Result<Versioned<Occupant>, StoredSessionFailure> {
    let raw: serde_json::Value = serde_json::from_slice(bytes).map_err(|cause| {
        StoredSessionFailure::OAuth(decode_failure_with_source("payload", cause))
    })?;
    let schema_val = raw
        .get("schema")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| StoredSessionFailure::OAuth(decode_failure_for("schema")))?;
    let schema = u8::try_from(schema_val).map_err(|cause| {
        StoredSessionFailure::OAuth(decode_failure_with_source("schema", cause))
    })?;
    if schema != 2 {
        return Err(StoredSessionFailure::SchemaVersion {
            found: schema,
            expected: 2,
        });
    }
    if raw.get("session").is_some_and(serde_json::Value::is_null) {
        return Err(StoredSessionFailure::OAuth(decode_failure_for("session")));
    }
    let w: ActiveWire = serde_json::from_value(raw).map_err(|cause| {
        StoredSessionFailure::OAuth(decode_failure_with_source("payload", cause))
    })?;
    let epoch = SessionRevision::parse_epoch_hex(&w.epoch)
        .ok_or_else(|| StoredSessionFailure::OAuth(decode_failure_for("epoch")))?;
    let revision = SessionRevision::new(epoch, w.revision);
    let occupant = match w.session {
        None => Occupant::Vacant,
        Some(session_wire) => {
            let session = decode_session_wire(expected_network, session_wire)
                .map_err(StoredSessionFailure::OAuth)?;
            Occupant::Session(session)
        }
    };
    Ok(Versioned::new(revision, occupant))
}

fn decode_session_wire(
    expected_network: Option<OAuthNetwork>,
    w: SessionWire,
) -> Result<StoredSession, OAuthFailure> {
    let did = Did::new(w.did).map_err(|cause| decode_failure_with_source("did", cause))?;
    let resource = match &w.credential {
        CredentialWire::Bearer { .. } => neco_atproto_xrpc::XrpcOrigin::parse(&w.resource)
            .map_err(|cause| decode_failure_with_source("resource", cause))?,
        CredentialWire::OAuthDpop { network, .. } => {
            let origin = ServerOrigin::parse(*network, &w.resource)
                .map_err(|cause| decode_failure_with_source("resource", cause))?;
            neco_atproto_xrpc::XrpcOrigin::parse(origin.as_url().as_str())
                .map_err(|cause| decode_failure_with_source("resource", cause))?
        }
    };
    let credential = match w.credential {
        CredentialWire::Bearer { access, refresh } => SessionCredential::Bearer(BearerCredential {
            access: Secret::parse(access)?,
            refresh: refresh_from_wire(refresh)?,
        }),
        CredentialWire::OAuthDpop {
            network: saved_network,
            issuer,
            client_id,
            redirect_uri,
            scope,
            key,
            access,
            refresh,
        } => {
            if let Some(network) = expected_network {
                if saved_network != network {
                    return Err(decode_failure_for("network"));
                }
            }
            let issuer = ServerOrigin::parse(saved_network, &issuer)
                .map_err(|cause| decode_failure_with_source("issuer", cause))?;
            let client =
                OAuthClient::restore(saved_network, &client_id, &redirect_uri, scope.clone())?;
            SessionCredential::OAuthDpop(OAuthDpopCredential {
                network: saved_network,
                issuer,
                client,
                scope: Scopes::parse(scope)?,
                key: PrivateKey::parse(
                    neco_base64::decode_url_strict(&key)
                        .map_err(|cause| decode_failure_with_source("key", cause))?,
                )?,
                access: Secret::parse(access)?,
                refresh: refresh_from_wire(refresh)?,
            })
        }
    };
    Ok(StoredSession {
        binding: StoredSessionBinding::new(did, resource),
        credential,
    })
}

fn refresh_to_wire(state: &RefreshState) -> RefreshWire {
    match state {
        RefreshState::Unavailable => RefreshWire::Unavailable,
        RefreshState::Consumed => RefreshWire::Consumed,
        RefreshState::Available(t) => RefreshWire::Available(t.text().into()),
    }
}

fn refresh_from_wire(wire: RefreshWire) -> Result<RefreshState, OAuthFailure> {
    match wire {
        RefreshWire::Unavailable => Ok(RefreshState::Unavailable),
        RefreshWire::Consumed => Ok(RefreshState::Consumed),
        RefreshWire::Available(t) => Ok(RefreshState::Available(Secret::parse(t)?)),
    }
}

fn decode_failure_for(field: &'static str) -> OAuthFailure {
    let mut failure = OAuthFailure::new(
        oauth::OAuthOperation::Decode,
        oauth::OAuthStage::Active,
        oauth::OAuthFailureKind::Decode,
    );
    failure.cause.field = Some(field);
    failure
}

fn decode_failure_with_source(
    field: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> OAuthFailure {
    let mut failure = decode_failure_for(field);
    failure.cause.source = Some(std::sync::Arc::new(source));
    failure
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveWire {
    schema: u8,
    epoch: String,
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<SessionWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionWire {
    did: String,
    resource: String,
    credential: CredentialWire,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum CredentialWire {
    Bearer {
        access: String,
        refresh: RefreshWire,
    },
    OAuthDpop {
        network: OAuthNetwork,
        issuer: String,
        client_id: String,
        redirect_uri: String,
        scope: Vec<String>,
        key: String,
        access: String,
        refresh: RefreshWire,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", content = "token", deny_unknown_fields)]
enum RefreshWire {
    Unavailable,
    Available(String),
    Consumed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_decode_failure_names_condition() {
        let bytes = OAuthStoredBytes::from_bytes(b"{not-json".to_vec()).unwrap();
        let failure = StoredSession::decode(OAuthNetwork::Public, &bytes).unwrap_err();
        assert_eq!(failure.kind(), oauth::OAuthFailureKind::Decode);
    }

    #[test]
    fn schema_one_fails_with_version() {
        let legacy = br#"{"schema":1,"did":"did:plc:abcdefghijklmnopqrstuvwx","resource":"https://pds.example","credential":{"kind":"Bearer","access":"a","refresh":"r"}}"#;
        let bytes = OAuthStoredBytes::from_bytes(legacy.to_vec()).unwrap();
        let err = StoredSession::decode(OAuthNetwork::Public, &bytes).unwrap_err();
        assert!(matches!(
            err,
            StoredSessionFailure::SchemaVersion {
                found: 1,
                expected: 2
            }
        ));
    }

    #[test]
    fn schema_two_roundtrip() {
        let session = StoredSession::bearer(
            Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
            HttpUrl::parse("https://pds.example").unwrap(),
            "access-tok".into(),
            Some("refresh-tok".into()),
        )
        .unwrap();
        let rev = SessionRevision::new(0x0123456789abcdef0123456789abcdef, 5);
        let bytes = StoredSession::encode_record(rev, &Occupant::Session(session.clone())).unwrap();
        let decoded = StoredSession::decode_record(OAuthNetwork::Public, &bytes).unwrap();
        assert_eq!(decoded.revision, rev);
        match decoded.value {
            Occupant::Session(s) => assert_eq!(s.binding(), session.binding()),
            Occupant::Vacant => panic!("expected session"),
        }

        let vacant_bytes = StoredSession::encode_record(rev, &Occupant::Vacant).unwrap();
        let vacant_json: serde_json::Value =
            serde_json::from_slice(vacant_bytes.as_bytes()).unwrap();
        assert!(vacant_json.get("session").is_none());
        let decoded_vacant =
            StoredSession::decode_record(OAuthNetwork::Public, &vacant_bytes).unwrap();
        assert_eq!(decoded_vacant.revision, rev);
        assert!(matches!(decoded_vacant.value, Occupant::Vacant));
    }
}
