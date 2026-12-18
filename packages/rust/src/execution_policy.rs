use crate::{
    client::OperationSelection,
    credentials::{SessionCredential, StoredSession},
};
use neco_atproto_core::Did;
use neco_atproto_xrpc::XrpcOrigin;
use serde::Deserialize;
use std::fmt;

macro_rules! named_variants {
    ($name:ident { $($variant:ident),* $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($variant),*
        }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),*];
            fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => stringify!($variant)),*
                }
            }
        }
    };
}
named_variants!(RouteRole {
    PdsAccount,
    PdsAccountGateway,
    PdsPublic,
    PdsPublicAppGateway,
    PdsRepository,
    PublicAppView,
    Video,
});
named_variants!(RouteAuthority {
    Anonymous,
    Access,
    Refresh,
    Service,
    DelegatedService,
});
#[derive(Clone, Debug)]
pub struct RouteSelection {
    origin: XrpcOrigin,
    role: RouteRole,
    headers: Vec<(String, Vec<u8>)>,
    proxy: Option<String>,
}
impl RouteSelection {
    pub fn new(origin: &str, role: RouteRole) -> Result<Self, neco_atproto_xrpc::XrpcFailure> {
        Self::for_operation("", origin, role)
    }
    pub fn for_operation(
        operation: &str,
        origin: &str,
        role: RouteRole,
    ) -> Result<Self, neco_atproto_xrpc::XrpcFailure> {
        Ok(Self {
            origin: XrpcOrigin::parse_for(origin, operation)?,
            role,
            headers: Vec::new(),
            proxy: None,
        })
    }
    pub fn origin(&self) -> &XrpcOrigin {
        &self.origin
    }
    pub fn role(&self) -> RouteRole {
        self.role
    }
    pub fn with_headers(mut self, headers: Vec<(String, Vec<u8>)>) -> Result<Self, PolicyFailure> {
        for (name, _) in &headers {
            if [
                "authorization",
                "dpop",
                "host",
                "transfer-encoding",
                "content-type",
                "content-length",
                "accept",
                "atproto-proxy",
                "atproto-accept-labelers",
            ]
            .iter()
            .any(|protected| name.eq_ignore_ascii_case(protected))
            {
                return Err(PolicyFailure::ProtectedHeader);
            }
        }
        self.headers = headers;
        Ok(self)
    }
    pub fn with_proxy(mut self, did: Did, service_id: &str) -> Result<Self, PolicyFailure> {
        if service_id.is_empty()
            || !service_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err(PolicyFailure::Proxy);
        }
        self.proxy = Some(format!("{}#{service_id}", did.as_str()));
        Ok(self)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionTokenPurpose {
    Access,
    Refresh,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceTokenPurpose {
    Service,
    DelegatedService,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceAudience(String);
impl ServiceAudience {
    pub fn new(value: &str) -> Result<Self, PolicyFailure> {
        let (did, service) = value
            .split_once('#')
            .map_or((value, None), |(did, service)| (did, Some(service)));
        if let Err(err) = Did::new(did) {
            let _err = err;
            return Err(PolicyFailure::Audience);
        }
        if service.is_some_and(|service| {
            service.is_empty()
                || service.contains('#')
                || service
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        }) {
            return Err(PolicyFailure::Audience);
        }
        Ok(Self(value.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl From<Did> for ServiceAudience {
    fn from(did: Did) -> Self {
        Self(did.as_str().into())
    }
}

#[derive(Clone)]
pub struct ServiceCredential {
    issuer_account: Did,
    issuer_resource: XrpcOrigin,
    audience: ServiceAudience,
    lxm: neco_atproto_core::Nsid,
    expires_at: u64,
    purpose: ServiceTokenPurpose,
    recipient: XrpcOrigin,
    token: String,
}
impl fmt::Debug for ServiceCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServiceCredential([bound])")
    }
}
impl ServiceCredential {
    pub fn acquired(
        issuer: &StoredSession,
        audience: impl Into<ServiceAudience>,
        lxm: neco_atproto_core::Nsid,
        expires_at: u64,
        purpose: ServiceTokenPurpose,
        recipient: XrpcOrigin,
        token: String,
    ) -> Result<Self, PolicyFailure> {
        Self::from_acquisition(
            issuer.binding(),
            audience,
            lxm,
            expires_at,
            purpose,
            recipient,
            token,
        )
    }
    pub(crate) fn from_acquisition(
        issuer: &crate::credentials::StoredSessionBinding,
        audience: impl Into<ServiceAudience>,
        lxm: neco_atproto_core::Nsid,
        expires_at: u64,
        purpose: ServiceTokenPurpose,
        recipient: XrpcOrigin,
        token: String,
    ) -> Result<Self, PolicyFailure> {
        if token.is_empty()
            || token
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(PolicyFailure::Token);
        }
        let issuer_resource = match XrpcOrigin::parse(issuer.resource().as_str()) {
            Ok(origin) => origin,
            Err(err) => {
                let _err = err;
                return Err(PolicyFailure::Origin);
            }
        };
        Ok(Self {
            issuer_account: issuer.did().clone(),
            issuer_resource,
            audience: audience.into(),
            lxm,
            expires_at,
            purpose,
            recipient,
            token,
        })
    }
    pub fn issuer_account(&self) -> &Did {
        &self.issuer_account
    }
    pub fn issuer_resource(&self) -> &XrpcOrigin {
        &self.issuer_resource
    }
    pub fn audience(&self) -> &ServiceAudience {
        &self.audience
    }
    pub fn lxm(&self) -> &neco_atproto_core::Nsid {
        &self.lxm
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn purpose(&self) -> ServiceTokenPurpose {
        self.purpose
    }
    pub fn recipient(&self) -> &XrpcOrigin {
        &self.recipient
    }
}
pub(crate) const SERVICE_AUTH_EXP_PATH: &str =
    "com.atproto.server.getServiceAuth@/defs/main/parameters/properties/exp";

#[derive(Clone, Debug)]
pub enum PolicyFailure {
    UnknownOperation,
    SubscriptionRequiresStream,
    Route,
    Origin,
    Credential,
    Purpose,
    Token,
    Expiry,
    ExpiryOutOfRange(necoherence::semantic_codegen_runtime::Integer),
    ExpiryNegative(necoherence::semantic_codegen_runtime::Integer),
    Audience,
    MethodBinding,
    Recipient,
    ProviderSubject,
    ProviderQuery,
    ProtectedHeader,
    Proxy,
    Projection,
    QueryInteger,
    OutputContract,
}
impl fmt::Display for PolicyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SDK policy {:?}", self)
    }
}
impl std::error::Error for PolicyFailure {}

#[derive(Debug)]
pub enum ExpiryFailure {
    Policy(PolicyFailure),
    Runtime(crate::adapter::AdapterRuntimeFailure),
}
impl fmt::Display for ExpiryFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(policy) => policy.fmt(f),
            Self::Runtime(runtime) => runtime.fmt(f),
        }
    }
}
impl std::error::Error for ExpiryFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(policy) => Some(policy),
            Self::Runtime(runtime) => Some(runtime),
        }
    }
}
pub fn service_expiry(
    cx: &crate::adapter::Context,
    exp: &necoherence::semantic_codegen_runtime::Integer,
) -> Result<u64, ExpiryFailure> {
    if let Err(err) = exp.to_string().parse::<i64>() {
        let _err = err;
        return Err(ExpiryFailure::Policy(PolicyFailure::ExpiryOutOfRange(
            exp.clone(),
        )));
    }
    let wire =
        necoherence::semantic_codegen_runtime::integer_encode(cx.graph().profile(), None, exp)
            .map_err(|cause| {
                ExpiryFailure::Runtime(crate::adapter::AdapterRuntimeFailure::Runtime(cause))
            })?;
    cx.wire_context()
        .map_err(ExpiryFailure::Runtime)?
        .validate_value(SERVICE_AUTH_EXP_PATH, &wire)
        .map_err(|cause| {
            ExpiryFailure::Runtime(crate::adapter::AdapterRuntimeFailure::Runtime(cause))
        })?;
    let natural = match necoherence::semantic_codegen_runtime::Natural::try_from_integer(exp) {
        Ok(natural) => natural,
        Err(err) => {
            let _err = err;
            return Err(ExpiryFailure::Policy(PolicyFailure::ExpiryNegative(
                exp.clone(),
            )));
        }
    };
    match u64::try_from(&natural) {
        Ok(value) => Ok(value),
        Err(err) => {
            let _err = err;
            Err(ExpiryFailure::Policy(PolicyFailure::ExpiryOutOfRange(
                exp.clone(),
            )))
        }
    }
}
#[derive(Deserialize)]
struct Projection {
    operations: Vec<PolicyRow>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyRow {
    identity: String,
    route_choices: Vec<RouteChoice>,
    required_headers: Vec<HeaderRequirement>,
    provider_contract: Option<ProviderContract>,
    credential_binding: Option<Binding>,
}
#[derive(Deserialize)]
struct RouteChoice {
    selection: String,
    roles: Vec<String>,
}
#[derive(Deserialize)]
struct HeaderRequirement {
    name: String,
}
#[derive(Deserialize)]
struct ProviderContract {
    query: Vec<String>,
    output: String,
}
#[derive(Deserialize)]
struct Binding {
    aud: String,
    lxm: String,
    recipient: String,
}
pub struct ExecutionPolicy {
    rows: Vec<PolicyRow>,
}
#[derive(Clone, Copy)]
pub(crate) enum CredentialView<'a> {
    Anonymous,
    Bearer(&'a StoredSession, SessionTokenPurpose),
    OAuth(&'a StoredSession),
    Service(&'a ServiceCredential, u64),
}
pub(crate) struct CheckedRequest {
    pub headers: Vec<(String, Vec<u8>)>,
}
impl ExecutionPolicy {
    pub fn new() -> Result<Self, PolicyFailure> {
        let projection: Projection = match serde_json::from_str(crate::sdk_policy::POLICY_JSON) {
            Ok(projection) => projection,
            Err(err) => {
                let _err = err;
                return Err(PolicyFailure::Projection);
            }
        };
        Ok(Self {
            rows: projection.operations,
        })
    }
    pub fn identities(&self) -> impl Iterator<Item = &str> {
        self.rows.iter().map(|row| row.identity.as_str())
    }
    pub fn route_roles(&self, operation: &str, authority: RouteAuthority) -> Vec<RouteRole> {
        self.rows
            .iter()
            .filter(|row| row.identity == operation)
            .flat_map(|row| &row.route_choices)
            .filter(|choice| choice.selection == authority.name())
            .flat_map(|choice| &choice.roles)
            .filter_map(|role| {
                RouteRole::ALL
                    .iter()
                    .copied()
                    .find(|known| known.name() == role)
            })
            .collect()
    }
    pub(crate) fn provider_contract(
        &self,
        identity: &str,
    ) -> Result<(&[String], &str), PolicyFailure> {
        let contract = self
            .rows
            .iter()
            .find(|row| row.identity == identity)
            .and_then(|row| row.provider_contract.as_ref())
            .ok_or(PolicyFailure::Projection)?;
        Ok((
            &contract.query,
            contract
                .output
                .split(" (")
                .next()
                .ok_or(PolicyFailure::Projection)?,
        ))
    }
    pub(crate) fn provider_binding(
        &self,
        selection: OperationSelection,
        issuer_resource: &XrpcOrigin,
    ) -> Result<
        (
            ServiceAudience,
            neco_atproto_core::Nsid,
            XrpcOrigin,
            ServiceTokenPurpose,
        ),
        PolicyFailure,
    > {
        let row = self
            .rows
            .iter()
            .find(|row| row.identity == selection.identity())
            .ok_or(PolicyFailure::UnknownOperation)?;
        let binding = row
            .credential_binding
            .as_ref()
            .ok_or(PolicyFailure::Projection)?;
        let audience = if binding.aud == "did:web:<URL.hostname(bound-session-resource)>" {
            format!(
                "did:web:{}",
                issuer_resource
                    .as_url()
                    .host_str()
                    .ok_or(PolicyFailure::Audience)?
            )
        } else {
            binding.aud.clone()
        };
        let purpose = if row
            .route_choices
            .iter()
            .any(|choice| choice.selection == "DelegatedService")
        {
            ServiceTokenPurpose::DelegatedService
        } else {
            ServiceTokenPurpose::Service
        };
        let lxm = match neco_atproto_core::Nsid::new(binding.lxm.clone()) {
            Ok(lxm) => lxm,
            Err(err) => {
                let _err = err;
                return Err(PolicyFailure::MethodBinding);
            }
        };
        let recipient = match XrpcOrigin::parse(&binding.recipient) {
            Ok(recipient) => recipient,
            Err(err) => {
                let _err = err;
                return Err(PolicyFailure::Recipient);
            }
        };
        Ok((ServiceAudience(audience), lxm, recipient, purpose))
    }
    pub(crate) fn check(
        &self,
        selection: OperationSelection,
        route: &RouteSelection,
        credential: CredentialView<'_>,
        parameters: &necoherence::exact_json::JsonValue,
        encoded_len: usize,
        output_encoding: Option<&str>,
    ) -> Result<CheckedRequest, PolicyFailure> {
        let row = self
            .rows
            .iter()
            .find(|row| row.identity == selection.identity())
            .ok_or(PolicyFailure::UnknownOperation)?;
        let provider = selection == OperationSelection::BlueskyVideoUpload;
        let selected = match credential {
            CredentialView::Anonymous => "Anonymous",
            CredentialView::Bearer(session, purpose) => {
                if !matches!(session.credential(), SessionCredential::Bearer(_)) {
                    return Err(PolicyFailure::Credential);
                }
                if session.binding().resource_url().origin() != route.origin.as_url().origin() {
                    return Err(PolicyFailure::Origin);
                }
                match purpose {
                    SessionTokenPurpose::Access => "Access",
                    SessionTokenPurpose::Refresh => "Refresh",
                }
            }
            CredentialView::OAuth(session) => {
                if !matches!(session.credential(), SessionCredential::OAuthDpop(_)) {
                    return Err(PolicyFailure::Credential);
                }
                if session.binding().resource_url().origin() != route.origin.as_url().origin() {
                    return Err(PolicyFailure::Origin);
                }
                "Access"
            }
            CredentialView::Service(service, now) => {
                if now >= service.expires_at {
                    return Err(PolicyFailure::Expiry);
                }
                if service.recipient.as_url().origin() != route.origin.as_url().origin() {
                    return Err(PolicyFailure::Recipient);
                }
                if provider {
                    let binding = row
                        .credential_binding
                        .as_ref()
                        .ok_or(PolicyFailure::Projection)?;
                    let audience = if binding.aud.contains("<URL.hostname") {
                        format!(
                            "did:web:{}",
                            service
                                .issuer_resource
                                .as_url()
                                .host_str()
                                .ok_or(PolicyFailure::Audience)?
                        )
                    } else {
                        binding.aud.clone()
                    };
                    if service.audience.as_str() != audience {
                        return Err(PolicyFailure::Audience);
                    }
                    if service.lxm.as_str() != binding.lxm {
                        return Err(PolicyFailure::MethodBinding);
                    }
                    if service.recipient.as_url().origin().ascii_serialization()
                        != binding.recipient
                    {
                        return Err(PolicyFailure::Recipient);
                    }
                    let fields = match parameters {
                        necoherence::exact_json::JsonValue::Obj(fields) => fields,
                        _ => return Err(PolicyFailure::ProviderQuery),
                    };
                    let subject = fields
                        .iter()
                        .find(|(key, _)| key == "did")
                        .and_then(|(_, value)| {
                            if let necoherence::exact_json::JsonValue::Str(value) = value {
                                Some(value)
                            } else {
                                None
                            }
                        })
                        .ok_or(PolicyFailure::ProviderQuery)?;
                    if subject != service.issuer_account.as_str() {
                        return Err(PolicyFailure::ProviderSubject);
                    }
                }
                match service.purpose {
                    ServiceTokenPurpose::Service => "Service",
                    ServiceTokenPurpose::DelegatedService => "DelegatedService",
                }
            }
        };
        if !row.route_choices.iter().any(|choice| {
            choice.selection == selected
                && choice.roles.iter().any(|role| role == route.role.name())
        }) {
            return Err(PolicyFailure::Route);
        }
        if route.proxy.is_some()
            && (selected != "Access"
                || !matches!(
                    route.role,
                    RouteRole::PdsAccountGateway | RouteRole::PdsRepository
                ))
        {
            return Err(PolicyFailure::Proxy);
        }
        let mut headers = route.headers.clone();
        if let Some(encoding) = output_encoding {
            headers.push(("Accept".into(), encoding.as_bytes().to_vec()));
        }
        if row
            .required_headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case("Content-Length"))
            && (row.provider_contract.is_none() || provider)
        {
            headers.push((
                "Content-Length".into(),
                encoded_len.to_string().into_bytes(),
            ));
        }
        if let Some(proxy) = &route.proxy {
            headers.push(("atproto-proxy".into(), proxy.as_bytes().to_vec()));
        }
        let token = match credential {
            CredentialView::Bearer(session, purpose) => match session.credential() {
                SessionCredential::Bearer(bearer) => match purpose {
                    SessionTokenPurpose::Access => bearer.access.text(),
                    SessionTokenPurpose::Refresh => {
                        if !matches!(
                            bearer.refresh,
                            crate::credentials::RefreshState::Available(_)
                        ) {
                            return Err(PolicyFailure::Token);
                        }
                        return Ok(CheckedRequest { headers });
                    }
                },
                _ => return Err(PolicyFailure::Credential),
            },
            CredentialView::Service(service, _) => &service.token,
            CredentialView::Anonymous | CredentialView::OAuth(_) => {
                return Ok(CheckedRequest { headers })
            }
        };
        headers.push((
            "Authorization".into(),
            format!("Bearer {token}").into_bytes(),
        ));
        Ok(CheckedRequest { headers })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use necoherence::semantic_codegen_runtime as rt;

    #[test]
    fn service_expiry_boundaries() {
        let cx = crate::initialize_lexicon().expect("lexicon context");
        let zero = rt::Integer::from(0u64);
        assert!(rt::integer_encode(cx.graph().profile(), None, &zero).is_ok());
        assert_eq!(service_expiry(cx, &zero).expect("exp 0 is valid"), 0);

        let max_i64 = rt::Integer::from(i64::MAX);
        assert!(rt::integer_encode(cx.graph().profile(), None, &max_i64).is_ok());
        assert_eq!(
            service_expiry(cx, &max_i64).expect("exp i64::MAX is valid"),
            i64::MAX as u64
        );

        let neg = rt::Integer::from(-1i64);
        assert!(matches!(
            service_expiry(cx, &neg),
            Err(ExpiryFailure::Policy(PolicyFailure::ExpiryNegative(_)))
        ));

        let u64_max = rt::Integer::from(u64::MAX);
        assert!(matches!(
            service_expiry(cx, &u64_max),
            Err(ExpiryFailure::Policy(PolicyFailure::ExpiryOutOfRange(_)))
        ));

        let over_u64 = "18446744073709551616"
            .parse::<rt::Integer>()
            .expect("2^64 integer");
        assert!(matches!(
            service_expiry(cx, &over_u64),
            Err(ExpiryFailure::Policy(PolicyFailure::ExpiryOutOfRange(_)))
        ));

        let policy = ExecutionPolicy::new().expect("execution policy");
        let issuer = crate::credentials::StoredSession::bearer(
            Did::new("did:plc:issuer").expect("did"),
            crate::http_url::HttpUrl::parse("https://pds.example").expect("url"),
            "access".into(),
            None,
        )
        .expect("stored session");
        let recipient = XrpcOrigin::parse("https://recipient.example").expect("origin");
        let cred = ServiceCredential::acquired(
            &issuer,
            Did::new("did:plc:aud").expect("did"),
            neco_atproto_core::Nsid::new("com.atproto.repo.uploadBlob").expect("nsid"),
            100,
            ServiceTokenPurpose::Service,
            recipient.clone(),
            "service-token".into(),
        )
        .expect("service credential");
        let route = RouteSelection::new("https://recipient.example", RouteRole::PdsRepository)
            .expect("route");
        let err = policy
            .check(
                OperationSelection::Lexicon("com.atproto.repo.uploadBlob"),
                &route,
                CredentialView::Service(&cred, 100),
                &necoherence::exact_json::JsonValue::Null,
                0,
                None,
            )
            .err()
            .expect("exp == now must fail");
        assert!(matches!(err, PolicyFailure::Expiry));
    }

    #[test]
    fn service_expiry_int64_range() {
        let cx = crate::initialize_lexicon().expect("lexicon context");
        let u64_max = rt::Integer::from(u64::MAX);
        let err = service_expiry(cx, &u64_max).expect_err("u64::MAX must fail");
        assert!(matches!(
            err,
            ExpiryFailure::Policy(PolicyFailure::ExpiryOutOfRange(_))
        ));
        assert!(!matches!(err, ExpiryFailure::Policy(PolicyFailure::Expiry)));

        let over_u64 = "18446744073709551616"
            .parse::<rt::Integer>()
            .expect("2^64 integer");
        let err_big = service_expiry(cx, &over_u64).expect_err("2^64 must fail");
        assert!(matches!(
            err_big,
            ExpiryFailure::Policy(PolicyFailure::ExpiryOutOfRange(_))
        ));
        assert!(!matches!(
            err_big,
            ExpiryFailure::Policy(PolicyFailure::Expiry)
        ));
    }

    #[test]
    fn from_acquisition_rejects_empty_and_control_token() {
        let issuer = crate::credentials::StoredSession::bearer(
            Did::new("did:plc:issuer").expect("did"),
            crate::http_url::HttpUrl::parse("https://pds.example").expect("url"),
            "access".into(),
            None,
        )
        .expect("stored session");
        let recipient = XrpcOrigin::parse("https://recipient.example").expect("origin");
        let aud = Did::new("did:plc:aud").expect("did");
        let lxm = neco_atproto_core::Nsid::new("com.atproto.repo.uploadBlob").expect("nsid");
        for bad_token in ["", "tok\nen", "tok\0en", "tok en"] {
            let err = ServiceCredential::from_acquisition(
                issuer.binding(),
                aud.clone(),
                lxm.clone(),
                200,
                ServiceTokenPurpose::Service,
                recipient.clone(),
                bad_token.into(),
            )
            .expect_err("empty or control/whitespace token must fail");
            assert!(matches!(err, PolicyFailure::Token));
        }
    }
}
