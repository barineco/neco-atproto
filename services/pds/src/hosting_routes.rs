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

use crate::content_hash::ContentHashFailure;
use crate::core::PdsCore;
use crate::hosting::{
    execute_hosting_action, HostingActionNsid, HostingActionObservation, HostingActionReceipt,
    HostingFailure, HostingOutcome,
};

fn digest_hex(bytes: &[u8]) -> Result<String, ContentHashFailure> {
    crate::content_hash::sha256_hex(bytes)
}

fn probe_account(core: &PdsCore, did: &Did) -> Result<Option<(String, u64)>, PdsContextError> {
    let Some(bytes) = core
        .store
        .get_account_by_did(did.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("probe_account", "account loading failed").with_source(error),
            )
        })?
    else {
        return Ok(None);
    };
    let account = PdsCore::decode_account_bytes(&bytes)?;
    Ok(Some((
        account.declaration.receipt.identity().to_owned(),
        account.declaration.receipt.observation_revision(),
    )))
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
    let probed = match did {
        Some(did) => probe_account(core, did)?,
        None => None,
    };
    let (prev_state_identity, probed_version) = match probed {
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
            ServerFailure::new("bind_route_receipt", "hosting receipt verification failed")
                .with_source(error),
        )
    })?;
    persist_receipt(core, &receipt)?;
    Ok(receipt)
}

fn persist_receipt(
    core: &mut PdsCore,
    receipt: &HostingActionReceipt,
) -> Result<(), PdsContextError> {
    let _ = core
        .store
        .transact(
            crate::write_transaction::Operation::HostingReceipt,
            crate::write_transaction::TransactionTarget::HostingAction(
                receipt.action_identity().to_owned(),
            ),
            |view| crate::write_transaction::repository::decide_hosting_receipt(view, receipt),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("persist_receipt", "hosting receipt persistence failed")
                    .with_source(error),
            )
        })?;
    Ok(())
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
                    ServerFailure::new("reserve_signing_key", "invalid did")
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
            core.reserved_signing_keys
                .insert(signing_key.clone(), prepared);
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
                ServerFailure::new("reserve_signing_key", "signing key reservation failed")
                    .with_source(error),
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
        .load_account(did.as_str())?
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
    let marker = digest_output_with(&output, crate::contracts::encode_exact_json_bytes)?;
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

pub(crate) fn digest_output_with<E, F>(
    output: &JsonValue,
    encode: F,
) -> Result<String, PdsContextError>
where
    F: FnOnce(&JsonValue) -> Result<Vec<u8>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let bytes = encode(output).map_err(|err| {
        PdsContextError::Internal(
            ServerFailure::new("digest_output_with", "hosting output digest failed")
                .with_source(err),
        )
    })?;
    digest_hex(&bytes).map_err(crate::content_hash::internal(
        "hosting output digest failed",
    ))
}

fn invalid(message: &'static str) -> PdsContextError {
    PdsContextError::InvalidRequest(ServerFailure::new("invalid", message))
}

fn plc_failure(
    message: &'static str,
    cause: impl std::error::Error + Send + Sync + 'static,
) -> PdsContextError {
    PdsContextError::InvalidRequest(ServerFailure::new("plc_failure", message).with_source(cause))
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
            crate::contracts::encode_exact_json_bytes(input)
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
    let email = account
        .get("email")
        .and_then(serde_json::Value::as_str)
        .filter(|email| !email.is_empty())
        .ok_or_else(|| invalid("account does not have an email address"))?;
    let revision = crate::plc_tokens::get(&core.store, did)?
        .map(|record| {
            record
                .request_revision
                .checked_add(1)
                .ok_or_else(|| invalid("token revision overflow"))
        })
        .transpose()?
        .unwrap_or(1);
    let issued_at = crate::api::pds_current_timestamp().map_err(|err| {
        PdsContextError::Internal(
            ServerFailure::new(
                "request_plc_operation_signature_inner",
                "system clock before Unix epoch",
            )
            .with_source(err),
        )
    })?;
    let expires_at = issued_at
        .checked_add(900)
        .ok_or_else(|| invalid("token expiry overflow"))?;
    let token = core
        .token_issuer
        .issue_plc_operation(did.as_str(), issued_at, revision)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "request_plc_operation_signature_inner",
                    "PLC operation token issuance failed",
                )
                .with_source(error),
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
    crate::plc_tokens::put(&core.store, record)?;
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
                ServerFailure::new(
                    "request_plc_operation_signature_inner",
                    "PLC operation token delivery failed",
                )
                .with_source(cause),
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
    let mut raw = crate::contracts::encode_exact_to_serde_value(previous.operation().raw())
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    if raw.get("type").and_then(serde_json::Value::as_str) == Some("create") {
        let handle = raw
            .get("handle")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("Invalid operation"))?;
        let signing_key = raw
            .get("signingKey")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let service = raw
            .get("service")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        raw = serde_json::json!({
            "rotationKeys":previous.rotation_keys(),
            "alsoKnownAs":[format!("at://{handle}")],
            "verificationMethods":{"atproto":signing_key},
            "services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":service}}
        });
    }
    let input = crate::contracts::encode_exact_to_serde_value(input)
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    if let Some(raw_obj) = raw.as_object_mut() {
        for name in [
            "rotationKeys",
            "alsoKnownAs",
            "verificationMethods",
            "services",
        ] {
            if let Some(value) = input.get(name).filter(|value| !value.is_null()) {
                raw_obj.insert(name.to_owned(), value.clone());
            }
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
    let token_identity = crate::core::session_store_key(token)
        .map_err(crate::content_hash::internal("token digest failed"))?;
    let now = crate::api::pds_current_timestamp().map_err(|err| {
        PdsContextError::Internal(
            ServerFailure::new("sign_plc_operation_inner", "system clock before Unix epoch")
                .with_source(err),
        )
    })?;
    crate::plc_tokens::consume(&core.store, did, &token_identity, now)?;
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
    let output_text = necoherence::semantic_codegen_runtime::encode_json(operation.raw())
        .map_err(|cause| plc_failure("operation encoding failed", cause))?;
    let output: JsonValue = crate::contracts::parse_exact_json_str(&output_text)
        .map_err(|cause| plc_failure("operation encoding failed", cause))?;
    bind_route_receipt(
        core,
        HostingActionNsid::SignPlcOperation,
        Some(did.as_str().to_owned()),
        crate::contracts::encode_exact_json_bytes(input)
            .map_err(|cause| plc_failure("input encoding failed", cause))?,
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
    let raw_exact = input
        .get("operation")
        .ok_or_else(|| invalid("Invalid operation"))?
        .clone();
    let raw = crate::contracts::encode_exact_to_serde_value(&raw_exact)
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    if raw.get("type").and_then(serde_json::Value::as_str) != Some("plc_operation")
        || !raw.get("sig").is_some_and(serde_json::Value::is_string)
    {
        return Err(invalid("Invalid operation"));
    }
    let mut unsigned_exact = raw_exact.clone();
    let JsonValue::Obj(ref mut unsigned_members) = unsigned_exact else {
        return Err(invalid("Invalid operation"));
    };
    unsigned_members.retain(|(k, _)| k != "sig");
    neco_atproto_identity::plc::UnsignedPlcOperation::new(unsigned_exact, did.as_str())
        .map_err(|cause| plc_failure("Invalid operation", cause))?;
    let rotation = core
        .plc_signer
        .as_ref()
        .ok_or_else(|| invalid("PLC signer is unavailable"))?
        .did_key();
    if !raw
        .get("rotationKeys")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|keys| keys.iter().any(|key| key.as_str() == Some(rotation)))
    {
        return Err(invalid(
            "Rotation keys do not include server's rotation key",
        ));
    }
    let atproto_pds = raw
        .get("services")
        .and_then(|services| services.get("atproto_pds"));
    if atproto_pds
        .and_then(|service| service.get("type"))
        .and_then(serde_json::Value::as_str)
        != Some("AtprotoPersonalDataServer")
    {
        return Err(invalid("Incorrect type on atproto_pds service"));
    }
    if atproto_pds
        .and_then(|service| service.get("endpoint"))
        .and_then(serde_json::Value::as_str)
        != Some(core.pds_endpoint.as_str())
    {
        return Err(invalid("Incorrect endpoint on atproto_pds service"));
    }
    let signing_key = core
        .repository_signing
        .account_signing_key(did)
        .map_err(|cause| plc_failure("Incorrect signing key", cause))?;
    if raw
        .get("verificationMethods")
        .and_then(|methods| methods.get("atproto"))
        .and_then(serde_json::Value::as_str)
        != Some(signing_key.as_str())
    {
        return Err(invalid("Incorrect signing key"));
    }
    if let Some(account) = core.load_account(did.as_str())? {
        let alias = format!("at://{}", account.handle.as_str());
        if raw
            .get("alsoKnownAs")
            .and_then(|aliases| aliases.get(0))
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
    let operation = SignedPlcOperation::decode_update(raw_exact, &previous, did.as_str())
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
        crate::contracts::encode_exact_json_bytes(input)
            .map_err(|cause| plc_failure("input encoding failed", cause))?,
        Some(did),
        Some(request_digest.into_bytes()),
        None,
        Some(probe_account(core, did)?.map_or(1, |(_, revision)| revision + 1)),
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
    use neco_atproto_sync::PdsEventAuthScope;
    let account = core
        .load_account(did.as_str())?
        .ok_or_else(|| invalid("account not found"))?;
    let time = neco_atproto_sync::producer::sequence_time()
        .map_err(|cause| plc_failure("identity event time failed", cause))?;
    let authority = core
        .repository_signing
        .refresh_account_authority(state)
        .map_err(|cause| plc_failure("DID authority refresh failed", cause))?;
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
    let document_revision = authority.did_document_revision.clone();
    let authority_bytes = authority
        .encode()
        .map_err(|cause| plc_failure("DID authority encoding failed", cause))?;
    let expected_operation = crate::contracts::encode_exact_to_serde_value(state.operation().raw())
        .map_err(|cause| plc_failure("operation encoding failed", cause))?;
    let intent = crate::write_transaction::repository::IdentityEventIntent {
        did: did.clone(),
        expected_cid: state.cid().as_str().to_owned(),
        expected_operation,
        authority_receipt: authority_bytes,
        event_draft: crate::write_transaction::EventDraft {
            server_did: core.server_did.clone(),
            pds_endpoint: core.pds_endpoint.clone(),
            sequenced_at: time,
            auth_scope: scope,
            capability_identity: capability,
            creation_intent_id: None,
            kind: crate::write_transaction::EventDraftKind::Identity {
                did: did.clone(),
                handle: Some(account.handle),
                document_revision,
            },
        },
    };
    let outcome = core
        .store
        .transact(
            crate::write_transaction::Operation::IdentityEvent,
            crate::write_transaction::TransactionTarget::Account(did.clone()),
            |view| crate::write_transaction::repository::decide_identity_event(view, &intent),
        )
        .map_err(|cause| plc_failure("identity event persistence failed", cause))?;
    let events = match outcome {
        crate::write_transaction::Outcome::Admit(events) => events,
        crate::write_transaction::Outcome::Refuse(
            crate::write_transaction::repository::IdentityEventRefusal::PendingMissing,
        ) => return Err(invalid("pending PLC update is absent")),
        crate::write_transaction::Outcome::Refuse(
            crate::write_transaction::repository::IdentityEventRefusal::PendingMismatch,
        ) => {
            return Err(invalid(
                "pending PLC update differs from accepted operation",
            ))
        }
    };
    if let Some(bus) = &core.event_bus {
        let frames = crate::firehose::durable_event_frames_since(&events, 0).map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("publish_plc_identity", "identity event frame failed")
                    .with_source(cause),
            )
        })?;
        for frame in frames {
            bus.publish_durable(frame)
                .map_err(|cause| plc_failure("identity event publication failed", cause))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use neco_atproto_server_core::context::PdsContextError;
    use necoherence::exact_json::JsonValue;

    use super::digest_output_with;

    #[test]
    fn hosting_digest_failure_keeps_serde_source() {
        let err = digest_output_with(&JsonValue::Null, |_output| {
            serde_json::from_str::<Vec<u8>>("not-json")
        })
        .expect_err("injected encoder failure must fail");
        let PdsContextError::Internal(failure) = err else {
            panic!("expected internal server failure");
        };
        assert_eq!(failure.condition(), "hosting output digest failed");
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<serde_json::Error>())
            .is_some());
    }

    #[test]
    fn probe_reports_corrupted_declaration() {
        use neco_atproto_core::Did;

        let did = Did::new("did:plc:corruptprobe000000000000").expect("did");
        let app = crate::PdsBuilder::new(Did::new("did:web:localhost").expect("server did"))
            .jwt_secret([0x31; 32])
            .build_test_fixture();
        let core = app.state.lock().expect("state");
        core.store
            .persistent_clone()
            .expect("persistent")
            .metadata_write()
            .put_kv(
                crate::storage_ports::TABLE_ACCOUNTS,
                did.as_str(),
                br#"{"did":"did:plc:corruptprobe000000000000","handle":"corrupt.test","passwordHash":"hash","indexedAt":"2026-07-17T00:00:00Z","stateDeclaration":{"corrupt":true}}"#,
            )
            .expect("seed corrupted account");
        let err = super::probe_account(&core, &did).expect_err("corrupted declaration must fail");
        assert!(matches!(err, PdsContextError::Internal(_)));
    }
}
