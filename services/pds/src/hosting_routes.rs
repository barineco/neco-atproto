//! Route handlers that bind each executed hosting action to one persisted
//! receipt. External DID interactions run through the plc_directory port and the
//! PDS records the port result rather than driving orchestration itself.

use neco_atproto_core::Did;
use neco_atproto_identity::plc::{
    PlcOperationBuilder, PlcService, SignedPlcOperation, VerifiedPlcState,
};
use neco_atproto_server_core::context::PdsContextError;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use necoherence::exact_json::JsonValue;

use crate::account::AccountAvailability;
use crate::content_hash::ContentHashFailure;
use crate::core::PdsCore;
use crate::hosting::{
    execute_hosting_action, HostingActionNsid, HostingActionObservation, HostingActionReceipt,
    HostingFailure, HostingOutcome,
};

fn digest_hex(bytes: &[u8]) -> Result<String, ContentHashFailure> {
    crate::content_hash::sha256_hex(bytes)
}

fn probe_account(core: &PdsCore, did: &Did) -> Option<(String, u64)> {
    let bytes = core.store.get_account_by_did(did.as_str()).ok()??;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let availability: AccountAvailability =
        serde_json::from_value(value.get("availability")?.clone()).ok()?;
    Some((
        availability.receipt().identity().to_owned(),
        availability.receipt().observation_revision(),
    ))
}

fn seed_state(nsid: HostingActionNsid, did: Option<&Did>) -> Result<String, ContentHashFailure> {
    let did = did.map_or("-", Did::as_str);
    digest_hex(format!("hosting-prev\u{1f}{}\u{1f}{did}", nsid.as_wire()).as_bytes())
}

/// Bind and persist one receipt for an executed (or failed) hosting action.
#[allow(clippy::too_many_arguments)]
pub(crate) fn bind_route_receipt(
    core: &mut PdsCore,
    nsid: HostingActionNsid,
    auth_subject: Option<String>,
    input: Vec<u8>,
    did: Option<&Did>,
    external_request: Option<Vec<u8>>,
    external_response: Option<Vec<u8>>,
    observation_version_override: Option<u64>,
    outcome: HostingOutcome,
) -> Result<HostingActionReceipt, PdsContextError> {
    let (prev_state_identity, probed_version) = match did.and_then(|did| probe_account(core, did)) {
        Some(probed) => probed,
        None => (
            seed_state(nsid, did)
                .map_err(crate::content_hash::internal("hosting state digest failed"))?,
            0,
        ),
    };
    let did_observation_version = observation_version_override.unwrap_or(probed_version);
    let observation = HostingActionObservation {
        nsid,
        auth_subject,
        input,
        prev_state_identity,
        did_observation_version,
        external_request,
        external_response,
        outcome,
    };
    let receipt = execute_hosting_action(&observation).map_err(|error| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("hosting receipt verification failed").with_source(error),
        )
    })?;
    persist_receipt(core, &receipt)?;
    Ok(receipt)
}

fn persist_receipt(
    core: &mut PdsCore,
    receipt: &HostingActionReceipt,
) -> Result<(), PdsContextError> {
    let Some(store) = core.repository_store.as_ref() else {
        core.memory_hosting_receipts
            .insert(receipt.action_identity().to_owned(), receipt.clone());
        return Ok(());
    };
    let mut persistent = store.persistent().map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("hosting state lock failed").with_source(error),
        )
    })?;
    let mut next = persistent.state().clone();
    next.hosting_action_receipts
        .insert(receipt.action_identity().to_owned(), receipt.clone());
    persistent.replace(next).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("hosting receipt persistence failed").with_source(error),
        )
    })
}

fn record_repository_action(
    core: &mut PdsCore,
    nsid: HostingActionNsid,
    did: &Did,
    label: String,
    success: bool,
    failure: HostingFailure,
) {
    let outcome = if success {
        HostingOutcome::Result("ok".to_owned())
    } else {
        HostingOutcome::Failure(failure)
    };
    let _ = bind_route_receipt(
        core,
        nsid,
        Some(did.as_str().to_owned()),
        label.into_bytes(),
        Some(did),
        None,
        None,
        None,
        outcome,
    );
}

pub(crate) fn record_import_repo(core: &mut PdsCore, did: &Did, content_length: usize, ok: bool) {
    record_repository_action(
        core,
        HostingActionNsid::ImportRepo,
        did,
        format!("importRepo\u{1f}{}\u{1f}{content_length}", did.as_str()),
        ok,
        HostingFailure::InvalidRepository,
    );
}

pub(crate) fn record_list_missing_blobs(core: &mut PdsCore, did: &Did, ok: bool) {
    record_repository_action(
        core,
        HostingActionNsid::ListMissingBlobs,
        did,
        format!("listMissingBlobs\u{1f}{}", did.as_str()),
        ok,
        HostingFailure::InvalidRequest,
    );
}

pub(crate) fn record_upload_blob(core: &mut PdsCore, did: &Did, size: usize, ok: bool) {
    record_repository_action(
        core,
        HostingActionNsid::UploadBlob,
        did,
        format!("uploadBlob\u{1f}{}\u{1f}{size}", did.as_str()),
        ok,
        HostingFailure::InvalidRequest,
    );
}

pub(crate) fn record_account_lifecycle(core: &mut PdsCore, nsid: &str, did: &Did, ok: bool) {
    let action = match nsid {
        "com.atproto.server.activateAccount" => HostingActionNsid::ActivateAccount,
        "com.atproto.server.deactivateAccount" => HostingActionNsid::DeactivateAccount,
        "com.atproto.server.checkAccountStatus" => HostingActionNsid::CheckAccountStatus,
        _ => return,
    };
    record_repository_action(
        core,
        action,
        did,
        format!("{nsid}\u{1f}{}", did.as_str()),
        ok,
        HostingFailure::InvalidState,
    );
}

pub(crate) fn record_create_account(core: &mut PdsCore, did: &Did, ok: bool) {
    let outcome = if ok {
        HostingOutcome::Result("created".to_owned())
    } else {
        HostingOutcome::Failure(HostingFailure::InvalidRequest)
    };
    let _ = bind_route_receipt(
        core,
        HostingActionNsid::CreateAccount,
        None,
        format!("createAccount\u{1f}{}", did.as_str()).into_bytes(),
        Some(did),
        None,
        None,
        None,
        outcome,
    );
}

pub(crate) fn reserve_signing_key(
    core: &mut PdsCore,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let requested = input
        .get("did")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let did = match &requested {
        Some(value) => match Did::new(value.clone()) {
            Ok(did) => Some(did),
            Err(cause) => {
                bind_route_receipt(
                    core,
                    HostingActionNsid::ReserveSigningKey,
                    None,
                    value.clone().into_bytes(),
                    None,
                    None,
                    None,
                    None,
                    HostingOutcome::Failure(HostingFailure::InvalidRequest),
                )?;
                return Err(PdsContextError::InvalidRequest(
                    ServerFailure::new("invalid did")
                        .with_subject(value.clone())
                        .with_source(cause),
                ));
            }
        },
        None => None,
    };
    let input_bytes = requested.clone().unwrap_or_default().into_bytes();
    let prepared = core.repository_signing.prepare_account_key();
    match prepared {
        Ok(prepared) => {
            let signing_key = prepared.public_key().did_key();
            bind_route_receipt(
                core,
                HostingActionNsid::ReserveSigningKey,
                None,
                input_bytes,
                did.as_ref(),
                None,
                None,
                None,
                HostingOutcome::Result(signing_key.clone()),
            )?;
            Ok(JsonValue::Obj(vec![(
                "signingKey".to_owned(),
                JsonValue::Str(signing_key),
            )]))
        }
        Err(error) => {
            bind_route_receipt(
                core,
                HostingActionNsid::ReserveSigningKey,
                None,
                input_bytes,
                did.as_ref(),
                None,
                None,
                None,
                HostingOutcome::Failure(HostingFailure::StorageFailure),
            )?;
            Err(PdsContextError::Internal(
                ServerFailure::new("signing key reservation failed").with_source(error),
            ))
        }
    }
}

pub(crate) fn get_recommended_did_credentials(
    core: &mut PdsCore,
    did: &Did,
) -> Result<JsonValue, PdsContextError> {
    let rotation = core
        .plc_signer
        .as_ref()
        .map(|signer| signer.did_key().to_owned());
    let handle = core
        .accounts
        .get(did.as_str())
        .map(|account| account.handle.as_str().to_owned());
    let endpoint = core.pds_endpoint.clone();
    let rotation_keys = rotation
        .iter()
        .map(|key| JsonValue::Str(key.clone()))
        .collect();
    let signing_key = core
        .repository_signing
        .account_signing_key(did)
        .map_err(|cause| plc_failure("account signing key is unavailable", cause))?;
    let verification = vec![("atproto".to_owned(), JsonValue::Str(signing_key))];
    let also_known_as = handle
        .into_iter()
        .map(|handle| JsonValue::Str(format!("at://{handle}")))
        .collect();
    let output = JsonValue::Obj(vec![
        ("rotationKeys".to_owned(), JsonValue::Arr(rotation_keys)),
        ("alsoKnownAs".to_owned(), JsonValue::Arr(also_known_as)),
        (
            "verificationMethods".to_owned(),
            JsonValue::Obj(verification),
        ),
        (
            "services".to_owned(),
            JsonValue::Obj(vec![(
                "atproto_pds".to_owned(),
                JsonValue::Obj(vec![
                    (
                        "type".to_owned(),
                        JsonValue::Str("AtprotoPersonalDataServer".to_owned()),
                    ),
                    ("endpoint".to_owned(), JsonValue::Str(endpoint)),
                ]),
            )]),
        ),
    ]);
    let marker = digest_hex(&serde_json::to_vec(&output).unwrap_or_default()).map_err(
        crate::content_hash::internal("hosting output digest failed"),
    )?;
    bind_route_receipt(
        core,
        HostingActionNsid::GetRecommendedDidCredentials,
        Some(did.as_str().to_owned()),
        Vec::new(),
        Some(did),
        None,
        None,
        None,
        HostingOutcome::Result(marker),
    )?;
    Ok(output)
}

fn invalid(message: &'static str) -> PdsContextError {
    PdsContextError::InvalidRequest(ServerFailure::new(message))
}

fn plc_failure(
    message: &'static str,
    cause: impl std::error::Error + Send + Sync + 'static,
) -> PdsContextError {
    PdsContextError::InvalidRequest(ServerFailure::new(message).with_source(cause))
}

fn record_plc_result(
    core: &mut PdsCore,
    did: &Did,
    nsid: HostingActionNsid,
    input: &JsonValue,
    result: Result<JsonValue, PdsContextError>,
) -> Result<JsonValue, PdsContextError> {
    if result.is_err() {
        bind_route_receipt(
            core,
            nsid,
            Some(did.as_str().to_owned()),
            serde_json::to_vec(input)
                .map_err(|cause| plc_failure("input encoding failed", cause))?,
            Some(did),
            None,
            None,
            None,
            HostingOutcome::Failure(HostingFailure::InvalidDidOperation),
        )?;
    }
    result
}

pub(crate) fn request_plc_operation_signature(
    core: &mut PdsCore,
    did: &Did,
) -> Result<JsonValue, PdsContextError> {
    let result = request_plc_operation_signature_inner(core, did);
    record_plc_result(
        core,
        did,
        HostingActionNsid::RequestPlcOperationSignature,
        &JsonValue::Obj(vec![]),
        result,
    )
}

pub(crate) fn sign_plc_operation(
    core: &mut PdsCore,
    did: &Did,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let result = sign_plc_operation_inner(core, did, input);
    record_plc_result(
        core,
        did,
        HostingActionNsid::SignPlcOperation,
        input,
        result,
    )
}

pub(crate) fn submit_plc_operation(
    core: &mut PdsCore,
    did: &Did,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let result = submit_plc_operation_inner(core, did, input);
    record_plc_result(
        core,
        did,
        HostingActionNsid::SubmitPlcOperation,
        input,
        result,
    )
}

fn request_plc_operation_signature_inner(
    core: &mut PdsCore,
    did: &Did,
) -> Result<JsonValue, PdsContextError> {
    let delivery = core
        .email_token_delivery
        .clone()
        .ok_or_else(|| invalid("PLC operation token delivery is unavailable"))?;
    let account_bytes = core
        .store
        .get_account_by_did(did.as_str())
        .map_err(|cause| plc_failure("account loading failed", cause))?
        .ok_or_else(|| invalid("account not found"))?;
    let account: serde_json::Value = serde_json::from_slice(&account_bytes)
        .map_err(|cause| plc_failure("account decoding failed", cause))?;
    let email = account["email"]
        .as_str()
        .filter(|email| !email.is_empty())
        .ok_or_else(|| invalid("account does not have an email address"))?;
    let revision = core
        .plc_tokens
        .get(did)?
        .map(|record| {
            record
                .request_revision
                .checked_add(1)
                .ok_or_else(|| invalid("token revision overflow"))
        })
        .transpose()?
        .unwrap_or(1);
    let issued_at = crate::api::pds_current_timestamp();
    let expires_at = issued_at
        .checked_add(900)
        .ok_or_else(|| invalid("token expiry overflow"))?;
    let token = core
        .token_issuer
        .issue_plc_operation(did.as_str(), issued_at, revision)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("PLC operation token issuance failed").with_source(error),
            )
        })?;
    let record = crate::account::EmailTokenRecord {
        consumed: false,
        did: did.as_str().to_owned(),
        token_identity: crate::core::session_store_key(&token)
            .map_err(crate::content_hash::internal("token digest failed"))?,
        issued_at,
        expires_at,
        request_revision: revision,
    };
    core.plc_tokens.put(record)?;
    delivery
        .deliver(
            crate::account::EmailTokenPurpose::PlcOperation,
            did,
            email,
            &token,
            expires_at,
        )
        .map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("PLC operation token delivery failed").with_source(cause),
            )
        })?;
    bind_route_receipt(
        core,
        HostingActionNsid::RequestPlcOperationSignature,
        Some(did.as_str().to_owned()),
        did.as_str().as_bytes().to_vec(),
        Some(did),
        None,
        None,
        None,
        HostingOutcome::Result("delivered".to_owned()),
    )?;
    Ok(JsonValue::Obj(Vec::new()))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateFields {
    rotation_keys: Vec<String>,
    also_known_as: Vec<String>,
    verification_methods: std::collections::BTreeMap<String, String>,
    services: std::collections::BTreeMap<String, UpdateService>,
}

#[derive(serde::Deserialize)]
struct UpdateService {
    #[serde(rename = "type")]
    service_type: String,
    endpoint: String,
}

fn update_builder(
    previous: &VerifiedPlcState,
    input: &JsonValue,
) -> Result<PlcOperationBuilder, PdsContextError> {
    let mut raw = previous.operation().raw().clone();
    if raw["type"] == "create" {
        raw = serde_json::json!({
            "rotationKeys":previous.rotation_keys(),
            "alsoKnownAs":[format!("at://{}", raw["handle"].as_str().ok_or_else(|| invalid("Invalid operation"))?)],
            "verificationMethods":{"atproto":raw["signingKey"]},
            "services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":raw["service"]}}
        });
    }
    let input =
        serde_json::to_value(input).map_err(|cause| plc_failure("Invalid operation", cause))?;
    for name in [
        "rotationKeys",
        "alsoKnownAs",
        "verificationMethods",
        "services",
    ] {
        if let Some(value) = input.get(name).filter(|value| !value.is_null()) {
            raw[name] = value.clone();
        }
    }
    let fields: UpdateFields =
        serde_json::from_value(raw).map_err(|cause| plc_failure("Invalid operation", cause))?;
    let mut builder = PlcOperationBuilder::new();
    for key in fields.rotation_keys {
        builder = builder.rotation_key(key);
    }
    for alias in fields.also_known_as {
        builder = builder.also_known_as(alias);
    }
    for (name, key) in fields.verification_methods {
        builder = builder.verification_method(name, key);
    }
    for (name, service) in fields.services {
        builder = builder.service(
            name,
            PlcService::new(service.service_type, service.endpoint),
        );
    }
    Ok(builder)
}

fn sign_plc_operation_inner(
    core: &mut PdsCore,
    did: &Did,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    if core.email_token_delivery.is_none() {
        return Err(invalid("PLC operation token delivery is unavailable"));
    }
    let token = input
        .get("token")
        .and_then(JsonValue::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| invalid("email confirmation token required to sign PLC operations"))?;
    let mut record = core
        .plc_tokens
        .get(did)?
        .ok_or_else(|| invalid("Token is invalid"))?;
    if record.consumed
        || record.token_identity
            != crate::core::session_store_key(token)
                .map_err(crate::content_hash::internal("token digest failed"))?
    {
        return Err(invalid("Token is invalid"));
    }
    if crate::api::pds_current_timestamp() >= record.expires_at {
        return Err(invalid("Token has expired"));
    }
    record.consumed = true;
    core.plc_tokens.put(record)?;
    let directory = core
        .plc_directory
        .clone()
        .ok_or_else(|| invalid("PLC directory is unavailable"))?;
    let previous = directory
        .current_state(did)
        .map_err(|cause| plc_failure("PLC state verification failed", cause))?;
    if previous.deactivated() {
        return Err(invalid("Did is tombstoned"));
    }
    let signer = core
        .plc_signer
        .clone()
        .ok_or_else(|| invalid("PLC signer is unavailable"))?;
    let operation = update_builder(&previous, input)?
        .build_update(&previous)
        .and_then(|unsigned| unsigned.sign_update(signer.as_ref(), &previous))
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    let output_text = serde_json::to_string(operation.raw())
        .map_err(|cause| plc_failure("operation encoding failed", cause))?;
    let output: JsonValue = crate::contracts::parse_exact_json_str(&output_text)
        .map_err(|cause| plc_failure("operation encoding failed", cause))?;
    bind_route_receipt(
        core,
        HostingActionNsid::SignPlcOperation,
        Some(did.as_str().to_owned()),
        serde_json::to_vec(input).map_err(|cause| plc_failure("input encoding failed", cause))?,
        Some(did),
        None,
        Some(operation.canonical_bytes().to_vec()),
        None,
        HostingOutcome::Result("signed".to_owned()),
    )?;
    Ok(JsonValue::Obj(vec![("operation".to_owned(), output)]))
}

fn submit_plc_operation_inner(
    core: &mut PdsCore,
    did: &Did,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let raw = input
        .get("operation")
        .ok_or_else(|| invalid("Invalid operation"))?;
    let raw = serde_json::to_value(raw).map_err(|cause| plc_failure("Invalid operation", cause))?;
    if raw["type"] != "plc_operation" || !raw["sig"].is_string() {
        return Err(invalid("Invalid operation"));
    }
    let mut unsigned = raw.clone();
    unsigned
        .as_object_mut()
        .ok_or_else(|| invalid("Invalid operation"))?
        .remove("sig");
    neco_atproto_identity::plc::UnsignedPlcOperation::new(unsigned, did.as_str())
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    let rotation = core
        .plc_signer
        .as_ref()
        .ok_or_else(|| invalid("PLC signer is unavailable"))?
        .did_key();
    if !raw["rotationKeys"]
        .as_array()
        .is_some_and(|keys| keys.iter().any(|key| key.as_str() == Some(rotation)))
    {
        return Err(invalid(
            "Rotation keys do not include server's rotation key",
        ));
    }
    if raw["services"]["atproto_pds"]["type"] != "AtprotoPersonalDataServer" {
        return Err(invalid("Incorrect type on atproto_pds service"));
    }
    if raw["services"]["atproto_pds"]["endpoint"].as_str() != Some(core.pds_endpoint.as_str()) {
        return Err(invalid("Incorrect endpoint on atproto_pds service"));
    }
    let signing_key = core
        .repository_signing
        .account_signing_key(did)
        .map_err(|cause| plc_failure("Incorrect signing key", cause))?;
    if raw["verificationMethods"]["atproto"].as_str() != Some(signing_key.as_str()) {
        return Err(invalid("Incorrect signing key"));
    }
    if let Some(account) = core.accounts.get(did.as_str()) {
        let alias = format!("at://{}", account.handle.as_str());
        if raw["alsoKnownAs"]
            .get(0)
            .and_then(serde_json::Value::as_str)
            != Some(alias.as_str())
        {
            return Err(invalid("Incorrect handle in alsoKnownAs"));
        }
    }
    let directory = core
        .plc_directory
        .clone()
        .ok_or_else(|| invalid("PLC directory is unavailable"))?;
    let previous = directory
        .current_state(did)
        .map_err(|cause| plc_failure("PLC state verification failed", cause))?;
    let operation = SignedPlcOperation::decode_update(raw, &previous, did.as_str())
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    let next = previous
        .apply(&operation)
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    crate::plc_update::prepare_pending_update(core, did, &previous, &operation)?;
    let request_digest = directory
        .submit_operation(did, &operation)
        .map_err(|cause| plc_failure("PLC operation submission failed", cause))?;
    publish_plc_identity(core, did, &next, &request_digest)?;
    bind_route_receipt(
        core,
        HostingActionNsid::SubmitPlcOperation,
        Some(did.as_str().to_owned()),
        serde_json::to_vec(input).map_err(|cause| plc_failure("input encoding failed", cause))?,
        Some(did),
        Some(request_digest.into_bytes()),
        None,
        Some(probe_account(core, did).map_or(1, |(_, revision)| revision + 1)),
        HostingOutcome::Result("submitted".to_owned()),
    )?;
    Ok(JsonValue::Obj(Vec::new()))
}

pub(crate) fn publish_plc_identity(
    core: &PdsCore,
    did: &Did,
    state: &VerifiedPlcState,
    request_digest: &str,
) -> Result<(), PdsContextError> {
    use neco_atproto_sync::{
        PdsEventAuthScope, PdsEventCoverage, PdsEventCursor, PdsEventIdentity, PdsEventNamespace,
        PdsEventProvenance, PdsSourceGeneration,
    };
    let account = core
        .accounts
        .get(did.as_str())
        .ok_or_else(|| invalid("account not found"))?;
    let time = neco_atproto_sync::producer::sequence_time()
        .map_err(|cause| plc_failure("identity event time failed", cause))?;
    let Some(store) = core.repository_store.as_ref() else {
        if let Some(bus) = &core.event_bus {
            bus.publish_commit(|seq| {
                let payload = neco_atproto_sync::encode_identity_event(
                    seq,
                    did,
                    &time,
                    Some(&account.handle),
                )?;
                Ok(crate::firehose::build_identity_firehose_frame(seq, payload))
            })
            .map_err(|cause| plc_failure("identity event publication failed", cause))?;
        }
        return Ok(());
    };
    let authority = core
        .repository_signing
        .refresh_account_authority(state)
        .map_err(|cause| plc_failure("DID authority refresh failed", cause))?;
    let mut persistent = store
        .persistent()
        .map_err(|cause| plc_failure("event state loading failed", cause))?;
    let capability = digest_hex(
        format!(
            "plc-identity-event-v1\u{1f}{}\u{1f}{}\u{1f}{request_digest}",
            did.as_str(),
            state.cid().as_str(),
        )
        .as_bytes(),
    )
    .map_err(|cause| plc_failure("identity event capability digest failed", cause))?;
    let scope = PdsEventAuthScope::PublicSync {
        capability_identity: capability.clone(),
        declaration_revision: 1,
    };
    let seq = persistent
        .state()
        .events
        .last()
        .map_or(1, |event| event.cursor() + 1);
    let generation_identity = persistent.state().event_generation_identity.clone();
    let namespace = PdsEventNamespace::new(
        core.server_did.as_str().to_owned(),
        core.pds_endpoint.clone(),
        "com.atproto.sync.subscribeRepos".to_owned(),
    )
    .map_err(|cause| plc_failure("identity event namespace failed", cause))?;
    let source = format!("{}|{}", core.server_did.as_str(), core.pds_endpoint);
    let generation = PdsSourceGeneration::new(
        source.clone(),
        generation_identity.clone(),
        "persistent-store-open-v1".to_owned(),
        1,
    )
    .map_err(|cause| plc_failure("identity event generation failed", cause))?;
    let payload = neco_atproto_sync::encode_identity_event(seq, did, &time, Some(&account.handle))
        .map_err(|cause| plc_failure("identity event encoding failed", cause))?;
    let revision = authority.did_document_revision.clone();
    let payload_cid = crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload)
        .map_err(|cause| plc_failure("identity event CID computation failed", cause))?;
    let provenance = PdsEventProvenance::new(
        generation_identity.clone(),
        seq,
        payload_cid,
        "#identity".to_owned(),
        revision.clone(),
    )
    .map_err(|cause| plc_failure("identity event provenance failed", cause))?;
    let identity = PdsEventIdentity::new(namespace.clone(), provenance);
    let cursor = PdsEventCursor::new(namespace, generation_identity.clone(), seq)
        .map_err(|cause| plc_failure("identity event cursor failed", cause))?;
    let coverage = PdsEventCoverage::new(
        source,
        generation_identity,
        vec![did.as_str().to_owned()],
        vec!["#identity".to_owned()],
        scope.clone(),
        1024,
        seq,
    )
    .map_err(|cause| plc_failure("identity event coverage failed", cause))?;
    let (proof, witness) =
        neco_atproto_sync::verify_identity_event(&identity, did.as_str(), &revision, &payload)
            .map_err(|cause| plc_failure("identity event verification failed", cause))?;
    let event = crate::persistent_state::DurableEvent::new_identity(
        identity, generation, cursor, time, revision, payload, proof, witness, coverage, scope,
        capability,
    )
    .map_err(|cause| plc_failure("identity event construction failed", cause))?;
    let mut next = persistent.state().clone();
    let pending = next
        .pending_plc_updates
        .get(did.as_str())
        .ok_or_else(|| invalid("pending PLC update is absent"))?;
    if pending.cid != state.cid().as_str() || &pending.operation != state.operation().raw() {
        return Err(invalid(
            "pending PLC update differs from accepted operation",
        ));
    }
    next.pending_plc_updates.remove(did.as_str());
    next.events.push(event.clone());
    next.did_document_receipts.insert(
        did.as_str().to_owned(),
        authority
            .encode()
            .map_err(|cause| plc_failure("DID authority encoding failed", cause))?,
    );
    persistent
        .replace(next)
        .map_err(|cause| plc_failure("identity event persistence failed", cause))?;
    drop(persistent);
    if let Some(bus) = &core.event_bus {
        let frames = crate::firehose::durable_event_frames_since(&[event], 0).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("identity event frame failed").with_subject(cause),
            )
        })?;
        for frame in frames {
            bus.publish_durable(frame)
                .map_err(|cause| plc_failure("identity event publication failed", cause))?;
        }
    }
    Ok(())
}
