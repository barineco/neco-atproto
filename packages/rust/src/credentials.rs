use crate::oauth::{
    self,
    metadata::ServerOrigin,
    values::{NonceWire, Nonces, PrivateKey, Scopes, Secret},
    OAuthClient, OAuthFailure, OAuthNetwork, OAuthStoreKey, OAuthStoredBytes,
};
use neco_atproto_core::Did;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSessionBinding {
    did: Did,
    resource: neco_atproto_xrpc::XrpcOrigin,
}
impl StoredSessionBinding {
    pub fn did(&self) -> &Did {
        &self.did
    }
    pub fn resource(&self) -> &url::Url {
        self.resource.as_url()
    }
    pub(crate) fn new(did: Did, resource: neco_atproto_xrpc::XrpcOrigin) -> Self {
        Self { did, resource }
    }
}
#[derive(Clone)]
pub struct BearerCredential {
    pub(crate) access: Secret,
    pub(crate) refresh: Option<Secret>,
}
#[derive(Clone)]
pub struct OAuthDpopCredential {
    pub(crate) network: OAuthNetwork,
    pub(crate) issuer: ServerOrigin,
    pub(crate) client: OAuthClient,
    pub(crate) scope: Scopes,
    pub(crate) key: PrivateKey,
    pub(crate) nonces: Nonces,
    pub(crate) access: Secret,
    pub(crate) refresh: RefreshState,
    pub(crate) generation: u64,
}
#[derive(Clone)]
pub(crate) enum RefreshState {
    Unavailable,
    Available(Secret),
    Consumed,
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
        resource: url::Url,
        access: String,
        refresh: Option<String>,
    ) -> Result<Self, OAuthFailure> {
        Ok(Self {
            binding: StoredSessionBinding::new(
                did,
                neco_atproto_xrpc::XrpcOrigin::parse(resource.as_str())
                    .map_err(|_| oauth::values::invalid(oauth::OAuthPredicate::Resource))?,
            ),
            credential: SessionCredential::Bearer(BearerCredential {
                access: Secret::parse(access)?,
                refresh: refresh.map(Secret::parse).transpose()?,
            }),
        })
    }
    pub fn binding(&self) -> &StoredSessionBinding {
        &self.binding
    }
    pub fn credential(&self) -> &SessionCredential {
        &self.credential
    }
    pub fn store_key(&self) -> OAuthStoreKey {
        OAuthStoreKey::active()
    }
    pub fn token_generation(&self) -> Option<u64> {
        match &self.credential {
            SessionCredential::Bearer(_) => None,
            SessionCredential::OAuthDpop(d) => Some(d.generation),
        }
    }
    pub fn encode(&self) -> Result<OAuthStoredBytes, OAuthFailure> {
        let credential = match &self.credential {
            SessionCredential::Bearer(b) => CredentialWire::Bearer {
                access: b.access.text().into(),
                refresh: b.refresh.as_ref().map(|r| r.text().into()),
            },
            SessionCredential::OAuthDpop(d) => CredentialWire::OAuthDpop {
                network: d.network,
                issuer: d.issuer.as_url().to_string(),
                client_id: d.client.id().to_string(),
                redirect_uri: d.client.redirect().to_string(),
                scope: d.scope.list(),
                key: neco_base64::encode_url(d.key.bytes()),
                nonces: d.nonces.wire(),
                access: d.access.text().into(),
                refresh: match &d.refresh {
                    RefreshState::Unavailable => RefreshWire::Unavailable,
                    RefreshState::Consumed => RefreshWire::Consumed,
                    RefreshState::Available(t) => RefreshWire::Available(t.text().into()),
                },
                generation: d.generation,
            },
        };
        let wire = ActiveWire {
            schema: 1,
            did: self.binding.did.as_str().into(),
            resource: self.binding.resource.as_url().to_string(),
            credential,
        };
        let b = serde_json::to_vec(&wire).map_err(|_| decode_failure())?;
        OAuthStoredBytes::from_bytes(b).map_err(|_| decode_failure())
    }
    pub fn decode(network: OAuthNetwork, bytes: &OAuthStoredBytes) -> Result<Self, OAuthFailure> {
        let w: ActiveWire =
            serde_json::from_slice(bytes.as_bytes()).map_err(|_| decode_failure())?;
        if w.schema != 1 {
            return Err(decode_failure());
        }
        let did = Did::new(w.did).map_err(|_| decode_failure())?;
        let resource = match &w.credential {
            CredentialWire::Bearer { .. } => {
                neco_atproto_xrpc::XrpcOrigin::parse(&w.resource).map_err(|_| decode_failure())?
            }
            CredentialWire::OAuthDpop { .. } => {
                let origin =
                    ServerOrigin::parse(network, &w.resource).map_err(|_| decode_failure())?;
                neco_atproto_xrpc::XrpcOrigin::parse(origin.as_url().as_str())
                    .map_err(|_| decode_failure())?
            }
        };
        let credential = match w.credential {
            CredentialWire::Bearer { access, refresh } => {
                SessionCredential::Bearer(BearerCredential {
                    access: Secret::parse(access)?,
                    refresh: refresh.map(Secret::parse).transpose()?,
                })
            }
            CredentialWire::OAuthDpop {
                network: saved_network,
                issuer,
                client_id,
                redirect_uri,
                scope,
                key,
                nonces,
                access,
                refresh,
                generation,
            } => {
                if saved_network != network {
                    return Err(decode_failure());
                }
                let issuer = ServerOrigin::parse(network, &issuer).map_err(|_| decode_failure())?;
                let client =
                    OAuthClient::restore(network, &client_id, &redirect_uri, scope.clone())?;
                SessionCredential::OAuthDpop(OAuthDpopCredential {
                    network,
                    nonces: Nonces::decode(
                        network,
                        nonces,
                        &issuer,
                        Some(
                            &ServerOrigin::parse(network, resource.as_url().as_str())
                                .map_err(|_| decode_failure())?,
                        ),
                    )?,
                    issuer,
                    client,
                    scope: Scopes::parse(scope)?,
                    key: PrivateKey::parse(
                        neco_base64::decode_url_strict(&key).map_err(|_| decode_failure())?,
                    )?,
                    access: Secret::parse(access)?,
                    refresh: match refresh {
                        RefreshWire::Unavailable => RefreshState::Unavailable,
                        RefreshWire::Consumed => RefreshState::Consumed,
                        RefreshWire::Available(t) => RefreshState::Available(Secret::parse(t)?),
                    },
                    generation,
                })
            }
        };
        Ok(Self {
            binding: StoredSessionBinding::new(did, resource),
            credential,
        })
    }
}
fn decode_failure() -> OAuthFailure {
    OAuthFailure::new(
        oauth::OAuthOperation::Decode,
        oauth::OAuthStage::Active,
        oauth::OAuthFailureKind::Decode,
    )
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveWire {
    schema: u8,
    did: String,
    resource: String,
    credential: CredentialWire,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum CredentialWire {
    Bearer {
        access: String,
        refresh: Option<String>,
    },
    OAuthDpop {
        network: OAuthNetwork,
        issuer: String,
        client_id: String,
        redirect_uri: String,
        scope: Vec<String>,
        key: String,
        nonces: Vec<NonceWire>,
        access: String,
        refresh: RefreshWire,
        generation: u64,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "state", content = "token", deny_unknown_fields)]
enum RefreshWire {
    Unavailable,
    Available(String),
    Consumed,
}
