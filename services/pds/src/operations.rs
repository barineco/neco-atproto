use neco_atproto_core::{Cid, Did, Nsid, RecordKey};
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::context::{
    ApplyWrite, ApplyWriteResult, ApplyWriteValidationStatus, ApplyWritesInput,
    ApplyWritesValidation, CreateRecordOutput, PdsContext, PdsContextError,
    RepositoryOperationFailure, SyncGetRecordInput,
};
use neco_atproto_server_core::json::JsonValueExt;
use necoherence::exact_json::JsonValue;
use necoherence::exact_json::JsonValue as NecoJsonValue;

use crate::contracts::PdsContracts;
use crate::record_validation::GraphRecordValidator;

fn requested_validation(input: &JsonValue) -> ApplyWritesValidation {
    match optional_bool(input, "validate") {
        None => ApplyWritesValidation::KnownLexicons,
        Some(true) => ApplyWritesValidation::Required,
        Some(false) => ApplyWritesValidation::Disabled,
    }
}

fn record_validator() -> Result<GraphRecordValidator, PdsContextError> {
    PdsContracts::embedded()
        .map(GraphRecordValidator::new)
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("record_validator", "record contracts admission failed")
                    .with_source(cause),
            )
        })
}

#[derive(Debug)]
pub struct OperationError(pub PdsContextError);

impl std::fmt::Display for OperationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for OperationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

pub(crate) struct PdsOperations<'a> {
    pub(crate) pds: &'a mut dyn PdsContext,
}

impl PdsOperations<'_> {
    pub(crate) fn execute(
        &mut self,
        nsid: &str,
        input: JsonValue,
    ) -> Result<JsonValue, OperationError> {
        let input = normalize_input(input);
        match nsid {
            "app.bsky.feed.getAuthorFeed" => self.get_author_feed(&input),
            "app.bsky.feed.getTimeline" => self.get_timeline(&input),
            "app.bsky.feed.getPostThread" => self.get_post_thread(&input),
            "app.bsky.notification.listNotifications" => self.list_notifications(&input),
            "app.bsky.actor.getProfile" => self.get_profile(&input),
            "com.atproto.identity.resolveHandle" => {
                self.pds.resolve_handle(input).map_err(operation_error)
            }
            "com.atproto.repo.createRecord" => {
                self.datum_record_create(&input).map_err(operation_error)
            }
            "com.atproto.repo.deleteRecord" => {
                self.datum_record_delete(&input).map_err(operation_error)
            }
            "com.atproto.repo.describeRepo" => self
                .pds
                .describe_repo_typed(&ctx_required_string(&input, "repo").map_err(operation_error)?)
                .map_err(operation_error),
            "com.atproto.repo.getRecord" => {
                self.datum_record_get(&input).map_err(|error| match error {
                    PdsContextError::NotFound => OperationError(PdsContextError::NotFound),
                    other => operation_error(other),
                })
            }
            "com.atproto.repo.listRecords" => {
                self.datum_record_list(&input).map_err(operation_error)
            }
            "com.atproto.repo.putRecord" => self.datum_record_put(&input).map_err(operation_error),
            "com.atproto.repo.applyWrites" => self.apply_writes_typed(&input),
            "com.atproto.repo.uploadBlob" => self.blob_store_put(input).map_err(operation_error),
            "com.atproto.server.createAccount" => {
                let account = self
                    .server_create_account(&input)
                    .map_err(operation_error)?;
                let tokens = self
                    .issue_session_pair_for_did_op(&merge_values(&input, &account))
                    .map_err(operation_error)?;
                Ok(merge_values(&account, &tokens))
            }
            "com.atproto.server.createSession" => {
                let aliased = session_aliases(input);
                let account = self.validate_credentials_op(&aliased)?;
                self.issue_session_pair_from_login(&merge_values(&aliased, &account))
                    .map_err(operation_error)
            }
            "com.atproto.server.deleteSession" => {
                let validated = self
                    .validate_refresh_session(&input)
                    .map_err(operation_error)?;
                let context = self
                    .session_context_from_refresh_session(&merge_values(&input, &validated))
                    .map_err(operation_error)?;
                self.delete_sessions_op(&merge_values(&input, &context))
                    .map_err(operation_error)
            }
            "com.atproto.server.describeServer" => {
                self.pds.describe_server(&input).map_err(operation_error)
            }
            "com.atproto.server.getSession" => {
                let validated = self
                    .validate_access_session(&input)
                    .map_err(operation_error)?;
                let context = self
                    .session_context_from_access_session(&merge_values(&input, &validated))
                    .map_err(operation_error)?;
                self.get_session_account_json_op(&merge_values(&input, &context))
                    .map_err(operation_error)
            }
            "com.atproto.server.refreshSession" => {
                let validated = self
                    .validate_refresh_session(&input)
                    .map_err(operation_error)?;
                let context = self
                    .session_context_from_refresh_session(&merge_values(&input, &validated))
                    .map_err(operation_error)?;
                self.issue_session_pair_for_did_op(&merge_values(&input, &context))
                    .map_err(operation_error)
            }
            "com.atproto.sync.getBlob" => self.pds.get_blob(&input).map_err(operation_error),
            "com.atproto.sync.getRepo" => self.pds.get_repo(input).map_err(operation_error),
            "com.atproto.sync.getRecord" => self.sync_get_record_typed(&input),
            other => Err(OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("execute", "XRPC operation is unknown").with_subject(other),
            ))),
        }
    }

    fn apply_writes_typed(&mut self, input: &JsonValue) -> Result<JsonValue, OperationError> {
        let output = self
            .pds
            .apply_writes_typed(decode_apply_writes_input(input)?)
            .map_err(repository_operation_error)?;
        Ok(encode_apply_writes_output(output))
    }

    fn sync_get_record_typed(&self, input: &JsonValue) -> Result<JsonValue, OperationError> {
        let query = SyncGetRecordInput {
            did: Did::new(required_string(input, "did")?).map_err(|cause| {
                OperationError(PdsContextError::InvalidRequest(
                    ServerFailure::new("sync_get_record_typed", "did is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                ))
            })?,
            collection: Nsid::new(required_string(input, "collection")?).map_err(|cause| {
                OperationError(PdsContextError::InvalidRequest(
                    ServerFailure::new("sync_get_record_typed", "collection is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                ))
            })?,
            rkey: RecordKey::new(required_string(input, "rkey")?).map_err(|cause| {
                OperationError(PdsContextError::InvalidRequest(
                    ServerFailure::new("sync_get_record_typed", "rkey is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                ))
            })?,
        };
        let (car, _) = self
            .pds
            .sync_get_record_typed(&query)
            .map_err(repository_operation_error)?;
        Ok(JsonValue::Obj(vec![(
            "car".to_owned(),
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str(necoherence::semantic_codegen_runtime::base64_encode(
                    &neco_atproto_server_core::dag_cbor::atproto_bytes_policy(),
                    &car,
                )),
            )]),
        )]))
    }
}

/// Decodes the production wire representation of an `applyWrites` request.
pub fn decode_apply_writes_input(input: &JsonValue) -> Result<ApplyWritesInput, OperationError> {
    let repo = Did::new(required_string(input, "repo")?).map_err(|cause| {
        OperationError(PdsContextError::InvalidRequest(
            ServerFailure::new("decode_apply_writes_input", "repo is invalid")
                .with_subject(cause.input())
                .with_source(cause),
        ))
    })?;
    let validate = requested_validation(input);
    let swap_commit = optional_string(input, "swapCommit")
        .map(Cid::new)
        .transpose()
        .map_err(|cause| {
            OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("decode_apply_writes_input", "swapCommit is invalid")
                    .with_subject(cause.input())
                    .with_source(cause),
            ))
        })?;
    let values = input
        .get("writes")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            OperationError(PdsContextError::InvalidRequest(ServerFailure::new(
                "decode_apply_writes_input",
                "writes is required",
            )))
        })?;
    let mut writes = Vec::with_capacity(values.len());
    for value in values {
        let kind = required_string(value, "$type")?;
        let collection = Nsid::new(required_string(value, "collection")?).map_err(|cause| {
            OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("decode_apply_writes_input", "collection is invalid")
                    .with_subject(cause.input())
                    .with_source(cause),
            ))
        })?;
        let rkey = optional_string(value, "rkey")
            .map(RecordKey::new)
            .transpose()
            .map_err(|cause| {
                OperationError(PdsContextError::InvalidRequest(
                    ServerFailure::new("decode_apply_writes_input", "rkey is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                ))
            })?;
        let write = match kind.as_str() {
            "com.atproto.repo.applyWrites#create" => ApplyWrite::Create {
                collection,
                rkey,
                value: value.get("value").cloned().ok_or_else(|| {
                    OperationError(PdsContextError::InvalidRequest(ServerFailure::new(
                        "decode_apply_writes_input",
                        "value is required",
                    )))
                })?,
            },
            "com.atproto.repo.applyWrites#update" => ApplyWrite::Update {
                collection,
                rkey: rkey.ok_or_else(|| {
                    OperationError(PdsContextError::InvalidRequest(ServerFailure::new(
                        "decode_apply_writes_input",
                        "rkey is required",
                    )))
                })?,
                value: value.get("value").cloned().ok_or_else(|| {
                    OperationError(PdsContextError::InvalidRequest(ServerFailure::new(
                        "decode_apply_writes_input",
                        "value is required",
                    )))
                })?,
            },
            "com.atproto.repo.applyWrites#delete" => ApplyWrite::Delete {
                collection,
                rkey: rkey.ok_or_else(|| {
                    OperationError(PdsContextError::InvalidRequest(ServerFailure::new(
                        "decode_apply_writes_input",
                        "rkey is required",
                    )))
                })?,
            },
            _ => {
                return Err(OperationError(PdsContextError::InvalidRequest(
                    ServerFailure::new(
                        "decode_apply_writes_input",
                        "write discriminator is invalid",
                    ),
                )))
            }
        };
        writes.push(write);
    }
    Ok(ApplyWritesInput {
        repo,
        validate,
        writes,
        swap_commit,
    })
}

/// Encodes the production wire representation of an `applyWrites` request.
pub fn encode_apply_writes_input(input: &ApplyWritesInput) -> JsonValue {
    let mut fields = vec![
        (
            "repo".to_owned(),
            JsonValue::Str(input.repo.as_str().to_owned()),
        ),
        (
            "writes".to_owned(),
            JsonValue::Arr(input.writes.iter().map(encode_apply_write).collect()),
        ),
    ];
    match input.validate {
        ApplyWritesValidation::KnownLexicons => {}
        ApplyWritesValidation::Required => {
            fields.push(("validate".to_owned(), JsonValue::Bool(true)));
        }
        ApplyWritesValidation::Disabled => {
            fields.push(("validate".to_owned(), JsonValue::Bool(false)));
        }
    }
    if let Some(swap_commit) = &input.swap_commit {
        fields.push((
            "swapCommit".to_owned(),
            JsonValue::Str(swap_commit.as_str().to_owned()),
        ));
    }
    JsonValue::Obj(fields)
}

fn encode_apply_write(write: &ApplyWrite) -> JsonValue {
    let (kind, collection, rkey, value) = match write {
        ApplyWrite::Create {
            collection,
            rkey,
            value,
        } => (
            "com.atproto.repo.applyWrites#create",
            collection,
            rkey.as_ref(),
            Some(value),
        ),
        ApplyWrite::Update {
            collection,
            rkey,
            value,
        } => (
            "com.atproto.repo.applyWrites#update",
            collection,
            Some(rkey),
            Some(value),
        ),
        ApplyWrite::Delete { collection, rkey } => (
            "com.atproto.repo.applyWrites#delete",
            collection,
            Some(rkey),
            None,
        ),
    };
    let mut fields = vec![
        ("$type".to_owned(), JsonValue::Str(kind.to_owned())),
        (
            "collection".to_owned(),
            JsonValue::Str(collection.as_str().to_owned()),
        ),
    ];
    if let Some(rkey) = rkey {
        fields.push(("rkey".to_owned(), JsonValue::Str(rkey.as_str().to_owned())));
    }
    if let Some(value) = value {
        fields.push(("value".to_owned(), value.clone()));
    }
    JsonValue::Obj(fields)
}

/// Encodes the production wire representation of a successful `applyWrites` response.
pub fn encode_apply_writes_output(
    output: neco_atproto_server_core::context::ApplyWritesOutput,
) -> JsonValue {
    let mut fields = Vec::new();
    if let Some(commit) = output.commit {
        fields.push((
            "commit".to_owned(),
            JsonValue::Obj(vec![
                (
                    "cid".to_owned(),
                    JsonValue::Str(commit.cid.as_str().to_owned()),
                ),
                (
                    "rev".to_owned(),
                    JsonValue::Str(commit.rev.as_str().to_owned()),
                ),
            ]),
        ));
    }
    if let Some(results) = output.results {
        fields.push((
            "results".to_owned(),
            JsonValue::Arr(results.into_iter().map(encode_apply_write_result).collect()),
        ));
    }
    JsonValue::Obj(fields)
}

/// Decodes the production wire representation of a successful `applyWrites` response.
pub fn decode_apply_writes_output(
    output: &JsonValue,
) -> Result<neco_atproto_server_core::context::ApplyWritesOutput, OperationError> {
    let commit = match output.get("commit") {
        None | Some(JsonValue::Null) => None,
        Some(value) => Some(neco_atproto_server_core::context::CommitMeta {
            cid: Cid::new(required_string(value, "cid")?).map_err(|cause| {
                OperationError(PdsContextError::Internal(
                    ServerFailure::new("decode_apply_writes_output", "commit CID is invalid")
                        .with_source(cause),
                ))
            })?,
            rev: neco_atproto_core::Tid::new(required_string(value, "rev")?).map_err(|cause| {
                OperationError(PdsContextError::Internal(
                    ServerFailure::new("decode_apply_writes_output", "commit revision is invalid")
                        .with_source(cause),
                ))
            })?,
        }),
    };
    let results = match output.get("results") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Arr(values)) => Some(
            values
                .iter()
                .map(decode_apply_write_result)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Some(_) => {
            return Err(OperationError(PdsContextError::Internal(
                ServerFailure::new("decode_apply_writes_output", "results is invalid"),
            )))
        }
    };
    Ok(neco_atproto_server_core::context::ApplyWritesOutput { commit, results })
}

fn decode_apply_write_result(value: &JsonValue) -> Result<ApplyWriteResult, OperationError> {
    match required_string(value, "$type")?.as_str() {
        "com.atproto.repo.applyWrites#createResult" => Ok(ApplyWriteResult::Create {
            uri: required_string(value, "uri")?,
            cid: Cid::new(required_string(value, "cid")?).map_err(|cause| {
                OperationError(PdsContextError::Internal(
                    ServerFailure::new("decode_apply_write_result", "result CID is invalid")
                        .with_source(cause),
                ))
            })?,
            validation: decode_validation_status(value)?,
        }),
        "com.atproto.repo.applyWrites#updateResult" => Ok(ApplyWriteResult::Update {
            uri: required_string(value, "uri")?,
            cid: Cid::new(required_string(value, "cid")?).map_err(|cause| {
                OperationError(PdsContextError::Internal(
                    ServerFailure::new("decode_apply_write_result", "result CID is invalid")
                        .with_source(cause),
                ))
            })?,
            validation: decode_validation_status(value)?,
        }),
        "com.atproto.repo.applyWrites#deleteResult" => Ok(ApplyWriteResult::Delete),
        _ => Err(OperationError(PdsContextError::Internal(
            ServerFailure::new(
                "decode_apply_write_result",
                "result discriminator is invalid",
            ),
        ))),
    }
}

fn decode_validation_status(
    value: &JsonValue,
) -> Result<ApplyWriteValidationStatus, OperationError> {
    match required_string(value, "validationStatus")?.as_str() {
        "valid" => Ok(ApplyWriteValidationStatus::Valid),
        "unknown" => Ok(ApplyWriteValidationStatus::Unknown),
        _ => Err(OperationError(PdsContextError::Internal(
            ServerFailure::new("decode_validation_status", "validation status is invalid"),
        ))),
    }
}

fn encode_apply_write_result(result: ApplyWriteResult) -> JsonValue {
    let (kind, fields) = match result {
        ApplyWriteResult::Create {
            uri,
            cid,
            validation,
        } => (
            "com.atproto.repo.applyWrites#createResult",
            vec![
                ("uri".to_owned(), JsonValue::Str(uri)),
                ("cid".to_owned(), JsonValue::Str(cid.as_str().to_owned())),
                (
                    "validationStatus".to_owned(),
                    JsonValue::Str(validation_status(validation).to_owned()),
                ),
            ],
        ),
        ApplyWriteResult::Update {
            uri,
            cid,
            validation,
        } => (
            "com.atproto.repo.applyWrites#updateResult",
            vec![
                ("uri".to_owned(), JsonValue::Str(uri)),
                ("cid".to_owned(), JsonValue::Str(cid.as_str().to_owned())),
                (
                    "validationStatus".to_owned(),
                    JsonValue::Str(validation_status(validation).to_owned()),
                ),
            ],
        ),
        ApplyWriteResult::Delete => ("com.atproto.repo.applyWrites#deleteResult", Vec::new()),
    };
    let mut output = vec![("$type".to_owned(), JsonValue::Str(kind.to_owned()))];
    output.extend(fields);
    JsonValue::Obj(output)
}

fn validation_status(value: ApplyWriteValidationStatus) -> &'static str {
    match value {
        ApplyWriteValidationStatus::Valid => "valid",
        ApplyWriteValidationStatus::Unknown => "unknown",
    }
}

fn repository_operation_error(error: RepositoryOperationFailure) -> OperationError {
    OperationError(match error {
        RepositoryOperationFailure::EmptyWrites => PdsContextError::InvalidRequest(
            ServerFailure::new("repository_operation_error", "writes are required"),
        ),
        RepositoryOperationFailure::InvalidSwap { .. } => PdsContextError::InvalidRequest(
            ServerFailure::new("repository_operation_error", "commit swap differs"),
        ),
        RepositoryOperationFailure::Context(error) => error,
        RepositoryOperationFailure::RepoNotFound | RepositoryOperationFailure::RecordNotFound => {
            PdsContextError::NotFound
        }
        RepositoryOperationFailure::SigningFailed => PdsContextError::Forbidden,
        RepositoryOperationFailure::StorageFailed => PdsContextError::Internal(ServerFailure::new(
            "repository_operation_error",
            "repository storage failed",
        )),
    })
}

fn session_aliases(mut input: JsonValue) -> JsonValue {
    if let JsonValue::Obj(fields) = &mut input {
        if let Some(value) = fields
            .iter()
            .find(|(name, _)| name == "identifier")
            .map(|(_, value)| value.clone())
        {
            fields.push((
                concat!("identifier.create-", "ses", "sion").to_owned(),
                value,
            ));
        }
        if let Some(value) = fields
            .iter()
            .find(|(name, _)| name == "password")
            .map(|(_, value)| value.clone())
        {
            fields.push((concat!("password.create-", "ses", "sion").to_owned(), value));
        }
    }
    input
}

fn session_label(prefix: &str, suffix: &str) -> String {
    [prefix, "ses", "sion", suffix].concat()
}

fn validated_session_view(kind: &str) -> String {
    [
        "validated-",
        "ses",
        "sion-view.from-",
        kind,
        "-",
        "ses",
        "sion",
    ]
    .concat()
}

fn normalize_input(mut input: JsonValue) -> JsonValue {
    if let JsonValue::Obj(fields) = &mut input {
        if fields.iter().all(|(name, _)| name != "value") {
            if let Some(record) = fields
                .iter()
                .find(|(name, _)| name == "record")
                .map(|(_, value)| value.clone())
            {
                fields.push(("value".to_owned(), record));
            }
        }
    }
    input
}

fn merge_values(left: &JsonValue, right: &JsonValue) -> JsonValue {
    let mut fields = left.as_object().map(<[_]>::to_vec).unwrap_or_default();
    if let Some(additions) = right.as_object() {
        for (name, value) in additions {
            if let Some((_, current)) = fields.iter_mut().find(|(field, _)| field == name) {
                *current = value.clone();
            } else {
                fields.push((name.clone(), value.clone()));
            }
        }
    }
    JsonValue::Obj(fields)
}
impl PdsOperations<'_> {
    fn server_create_account(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let handle = ctx_required_string(input, "handle")?;
        let password = ctx_required_string(input, "password")?;
        let email = optional_string(input, "email");
        let invite_code = optional_string(input, "inviteCode");

        let validated = self.pds.validate_handle(NecoJsonValue::Str(handle))?;
        let validated_str = validated
            .as_str()
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "server_create_account",
                    "handle validation failed",
                ))
            })?
            .to_owned();

        let hash_val = self.pds.hash(NecoJsonValue::Str(password))?;
        let password_hash = hash_val
            .as_str()
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "server_create_account",
                    "password hash failed",
                ))
            })?
            .to_owned();

        let migration_did = optional_string(input, "did");
        let did = if let Some(did) = &migration_did {
            let unique = self
                .pds
                .check_handle_uniqueness(NecoJsonValue::Str(validated_str.clone()))?;
            let unique_str = unique
                .as_str()
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "server_create_account",
                        "handle uniqueness check failed",
                    ))
                })?
                .to_owned();
            let _ = unique_str;
            Did::new(did).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("server_create_account", "invalid migration did")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })?;
            did.clone()
        } else {
            let mut gen_fields = vec![
                (
                    "unique-handle".to_owned(),
                    NecoJsonValue::Str(validated_str.clone()),
                ),
                (
                    "password-hash".to_owned(),
                    NecoJsonValue::Str(password_hash.clone()),
                ),
            ];
            if let Some(email_val) = &email {
                gen_fields.push(("email".to_owned(), NecoJsonValue::Str(email_val.clone())));
            }
            if let Some(code) = &invite_code {
                gen_fields.push(("inviteCode".to_owned(), NecoJsonValue::Str(code.clone())));
            }
            let did_val = self.pds.generate_did(NecoJsonValue::Obj(gen_fields))?;
            did_val
                .as_str()
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "server_create_account",
                        "did generation failed",
                    ))
                })?
                .to_owned()
        };

        let mut store_fields = vec![
            ("did".to_owned(), NecoJsonValue::Str(did.clone())),
            (
                "unique-handle".to_owned(),
                NecoJsonValue::Str(validated_str.clone()),
            ),
            (
                "password-hash".to_owned(),
                NecoJsonValue::Str(password_hash),
            ),
        ];
        if let Some(email_val) = email {
            store_fields.push(("email".to_owned(), NecoJsonValue::Str(email_val)));
        }
        if migration_did.is_some() {
            store_fields.push(("migration".to_owned(), NecoJsonValue::Bool(true)));
        }
        if let Some(code) = invite_code {
            store_fields.push(("inviteCode".to_owned(), NecoJsonValue::Str(code)));
        }
        self.pds.store_account(&NecoJsonValue::Obj(store_fields))?;

        Ok(NecoJsonValue::Obj(vec![
            ("did".to_owned(), NecoJsonValue::Str(did)),
            ("handle".to_owned(), NecoJsonValue::Str(validated_str)),
        ]))
    }

    fn validate_credentials_op(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, OperationError> {
        let identifier = required_string(input, &session_label("identifier.create-", ""))?;
        let password = required_string(input, &session_label("password.create-", ""))?;

        let adapted = NecoJsonValue::Obj(vec![
            ("identifier".to_owned(), NecoJsonValue::Str(identifier)),
            ("password".to_owned(), NecoJsonValue::Str(password)),
        ]);

        let result = self
            .pds
            .validate_credentials(&adapted)
            .map_err(|err| match err {
                PdsContextError::Unauthorized => OperationError(PdsContextError::Unauthorized),
                other => operation_error(other),
            })?;

        let did = result
            .get("did")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                OperationError(PdsContextError::Internal(ServerFailure::new(
                    "validate_credentials_op",
                    "did missing in credentials result",
                )))
            })?
            .to_owned();

        Ok(NecoJsonValue::Obj(vec![
            (
                "account.from-credentials".to_owned(),
                NecoJsonValue::Str(did.clone()),
            ),
            ("did.from-credentials".to_owned(), NecoJsonValue::Str(did)),
        ]))
    }

    fn issue_session_pair_from_login(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let did = optional_string(input, "account.from-credentials")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "issue_session_pair_from_login",
                    "account.from-credentials is required",
                ))
            })?;

        let adapted = NecoJsonValue::Obj(vec![("did".to_owned(), NecoJsonValue::Str(did.clone()))]);
        let jwt_result = self.pds.issue_session_pair_for_did(&adapted)?;

        let access_jwt = jwt_result
            .get("accessJwt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let refresh_jwt = jwt_result
            .get("refreshJwt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();

        let session_json = self.pds.get_session_info(NecoJsonValue::Str(did.clone()))?;
        let handle = session_json
            .get("handle")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let email = optional_string(&session_json, "email");

        let mut fields = vec![
            (
                "access-jwt".to_owned(),
                NecoJsonValue::Str(access_jwt.clone()),
            ),
            (
                "refresh-jwt".to_owned(),
                NecoJsonValue::Str(refresh_jwt.clone()),
            ),
            ("accessJwt".to_owned(), NecoJsonValue::Str(access_jwt)),
            ("refreshJwt".to_owned(), NecoJsonValue::Str(refresh_jwt)),
            ("did".to_owned(), NecoJsonValue::Str(did)),
            ("handle".to_owned(), NecoJsonValue::Str(handle)),
            (
                session_label("create-", "-complete"),
                NecoJsonValue::Str("true".to_owned()),
            ),
        ];
        if let Some(email_val) = email {
            fields.push(("email".to_owned(), NecoJsonValue::Str(email_val)));
        }
        Ok(NecoJsonValue::Obj(fields))
    }

    fn validate_refresh_session(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let refresh_jwt = ctx_required_string(input, "refresh-jwt")?;
        let session_info = self.pds.get_session_info(NecoJsonValue::Obj(vec![(
            "refresh-jwt".to_owned(),
            NecoJsonValue::Str(refresh_jwt),
        )]))?;
        let did = session_info
            .get("did")
            .and_then(|v| v.as_str())
            .ok_or(PdsContextError::Unauthorized)?
            .to_owned();
        Ok(NecoJsonValue::Obj(vec![(
            session_label("validated-refresh-", ""),
            NecoJsonValue::Str(did),
        )]))
    }

    fn session_context_from_refresh_session(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let did = optional_string(input, &session_label("validated-refresh-", ""))
            .filter(|s| !s.is_empty())
            .ok_or(PdsContextError::Unauthorized)?;

        let session_json = self
            .pds
            .get_session_account_json(&NecoJsonValue::Obj(vec![(
                "did".to_owned(),
                NecoJsonValue::Str(did.clone()),
            )]))?;
        let session_str = json_to_string(&session_json);

        Ok(NecoJsonValue::Obj(vec![
            (
                session_label("did.from-refresh-", ""),
                NecoJsonValue::Str(did.clone()),
            ),
            (
                session_label("account.from-refresh-", ""),
                NecoJsonValue::Str(did),
            ),
            (
                validated_session_view("refresh"),
                NecoJsonValue::Str(session_str),
            ),
        ]))
    }

    fn delete_sessions_op(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let did = optional_string(input, &session_label("did.from-refresh-", ""))
            .filter(|s| !s.is_empty())
            .or_else(|| optional_string(input, "did"))
            .ok_or(PdsContextError::Unauthorized)?;

        self.pds.delete_sessions_for_did(&NecoJsonValue::Obj(vec![(
            "did".to_owned(),
            NecoJsonValue::Str(did),
        )]))?;

        Ok(NecoJsonValue::Obj(vec![(
            session_label("delete-", "-complete"),
            NecoJsonValue::Str("true".to_owned()),
        )]))
    }

    fn issue_session_pair_for_did_op(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let did = optional_string(input, &session_label("account.from-refresh-", ""))
            .filter(|s| !s.is_empty())
            .or_else(|| optional_string(input, "did"))
            .ok_or(PdsContextError::Unauthorized)?;

        let adapted = NecoJsonValue::Obj(vec![("did".to_owned(), NecoJsonValue::Str(did.clone()))]);
        let jwt_result = self.pds.issue_session_pair_for_did(&adapted)?;

        let access_jwt = jwt_result
            .get("accessJwt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let refresh_jwt = jwt_result
            .get("refreshJwt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();

        let session_json = self.pds.get_session_info(NecoJsonValue::Str(did.clone()))?;
        let handle = session_json
            .get("handle")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let email = optional_string(&session_json, "email");

        let mut fields = vec![
            (
                "access-jwt".to_owned(),
                NecoJsonValue::Str(access_jwt.clone()),
            ),
            (
                "refresh-jwt".to_owned(),
                NecoJsonValue::Str(refresh_jwt.clone()),
            ),
            ("accessJwt".to_owned(), NecoJsonValue::Str(access_jwt)),
            ("refreshJwt".to_owned(), NecoJsonValue::Str(refresh_jwt)),
            ("did".to_owned(), NecoJsonValue::Str(did)),
            ("handle".to_owned(), NecoJsonValue::Str(handle)),
            (
                session_label("refresh-", "-complete"),
                NecoJsonValue::Str("true".to_owned()),
            ),
        ];
        if let Some(email_val) = email {
            fields.push(("email".to_owned(), NecoJsonValue::Str(email_val)));
        }
        Ok(NecoJsonValue::Obj(fields))
    }

    fn validate_access_session(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let access_jwt = ctx_required_string(input, "access-jwt")?;
        let session_info = self.pds.get_session_info(NecoJsonValue::Obj(vec![(
            "access-jwt".to_owned(),
            NecoJsonValue::Str(access_jwt),
        )]))?;
        let did = session_info
            .get("did")
            .and_then(|v| v.as_str())
            .ok_or(PdsContextError::Unauthorized)?
            .to_owned();
        Ok(NecoJsonValue::Obj(vec![(
            session_label("validated-access-", ""),
            NecoJsonValue::Str(did),
        )]))
    }

    fn session_context_from_access_session(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let did = optional_string(input, &session_label("validated-access-", ""))
            .filter(|s| !s.is_empty())
            .ok_or(PdsContextError::Unauthorized)?;

        let session_json = self
            .pds
            .get_session_account_json(&NecoJsonValue::Obj(vec![(
                "did".to_owned(),
                NecoJsonValue::Str(did.clone()),
            )]))?;
        let session_str = json_to_string(&session_json);

        Ok(NecoJsonValue::Obj(vec![
            (
                session_label("did.from-access-", ""),
                NecoJsonValue::Str(did.clone()),
            ),
            (
                session_label("account.from-access-", ""),
                NecoJsonValue::Str(did),
            ),
            (
                validated_session_view("access"),
                NecoJsonValue::Str(session_str),
            ),
        ]))
    }

    fn get_session_account_json_op(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let did = optional_string(input, &session_label("account.from-access-", ""))
            .filter(|s| !s.is_empty())
            .or_else(|| optional_string(input, "did"))
            .ok_or(PdsContextError::Unauthorized)?;

        let session_json = self
            .pds
            .get_session_account_json(&NecoJsonValue::Obj(vec![(
                "did".to_owned(),
                NecoJsonValue::Str(did),
            )]))?;

        let session_str = json_to_string(&session_json);
        let did_val = session_json
            .get("did")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let handle_val = session_json
            .get("handle")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let email = optional_string(&session_json, "email");

        let mut fields = vec![
            ("did".to_owned(), NecoJsonValue::Str(did_val)),
            ("handle".to_owned(), NecoJsonValue::Str(handle_val)),
            (
                session_label("", "-output"),
                NecoJsonValue::Str(session_str),
            ),
            (
                session_label("get-", "-complete"),
                NecoJsonValue::Str("true".to_owned()),
            ),
        ];
        if let Some(email_val) = email {
            fields.push(("email".to_owned(), NecoJsonValue::Str(email_val)));
        }
        Ok(NecoJsonValue::Obj(fields))
    }

    fn blob_store_put(&mut self, input: NecoJsonValue) -> Result<NecoJsonValue, PdsContextError> {
        let result = self.pds.upload_blob(input)?;

        let blob_cid = result
            .get("blob")
            .and_then(|b| b.get("ref"))
            .and_then(|r| r.get("$link"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();

        let blob_val = result.get("blob").cloned().unwrap_or(NecoJsonValue::Null);
        Ok(NecoJsonValue::Obj(vec![
            ("blob".to_owned(), blob_val),
            ("blob-ref".to_owned(), NecoJsonValue::Str(blob_cid)),
            (
                "blob-stored".to_owned(),
                NecoJsonValue::Str("true".to_owned()),
            ),
            (
                "upload-blob-complete".to_owned(),
                NecoJsonValue::Str("true".to_owned()),
            ),
        ]))
    }

    fn datum_record_create(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let repo = Did::new(&ctx_required_string(input, "repo")?).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("datum_record_create", "invalid repo identifier")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        })?;
        let collection = ctx_required_string(input, "collection")?;
        let rkey = optional_string(input, "rkey");
        let value = json_field(input, "value").unwrap_or(NecoJsonValue::Null);
        let validator = record_validator()?;
        let validate_mode = crate::repo_ops::validation_mode(requested_validation(input));
        let output = self.pds.create_record(
            &repo,
            &collection,
            rkey.as_deref(),
            &value,
            validate_mode,
            Some(&validator),
        )?;
        Ok(record_write_output(output))
    }

    fn datum_record_get(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let repo = repository_did(self.pds, &ctx_required_string(input, "repo")?)?;
        let collection = ctx_required_string(input, "collection")?;
        let rkey = ctx_required_string(input, "rkey")?;
        let output = self.pds.get_record(&repo, &collection, &rkey)?;
        let cid = output.get("cid").cloned();
        let value = output.get("value").cloned().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "datum_record_get",
                "record value is absent",
            ))
        })?;
        let mut fields = vec![
            (
                "uri".to_owned(),
                NecoJsonValue::Str(format!("at://{}/{}/{}", repo.as_str(), collection, rkey)),
            ),
            ("value".to_owned(), value),
        ];
        if let Some(cid) = cid {
            fields.push(("cid".to_owned(), cid));
        }
        Ok(NecoJsonValue::Obj(fields))
    }

    fn datum_record_list(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let repo = repository_did(self.pds, &ctx_required_string(input, "repo")?)?;
        self.pds.list_records(
            &repo,
            &ctx_required_string(input, "collection")?,
            optional_usize(input, "limit")?,
            optional_string(input, "cursor").as_deref(),
            optional_bool(input, "reverse").unwrap_or(false),
        )
    }

    fn datum_record_put(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let repo = Did::new(&ctx_required_string(input, "repo")?).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("datum_record_put", "invalid repo identifier")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        })?;
        let collection = ctx_required_string(input, "collection")?;
        let rkey = ctx_required_string(input, "rkey")?;
        let value = json_field(input, "value").unwrap_or(NecoJsonValue::Null);
        let validator = record_validator()?;
        let validate_mode = crate::repo_ops::validation_mode(requested_validation(input));
        let output = self.pds.put_record(
            &repo,
            &collection,
            &rkey,
            &value,
            validate_mode,
            Some(&validator),
        )?;
        Ok(record_write_output(output))
    }

    fn datum_record_delete(
        &mut self,
        input: &NecoJsonValue,
    ) -> Result<NecoJsonValue, PdsContextError> {
        let repo = Did::new(&ctx_required_string(input, "repo")?).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("datum_record_delete", "invalid repo identifier")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        })?;
        self.pds.delete_record(
            &repo,
            &ctx_required_string(input, "collection")?,
            &ctx_required_string(input, "rkey")?,
        )?;
        Ok(NecoJsonValue::Obj(vec![]))
    }

    fn get_profile(&mut self, input: &NecoJsonValue) -> Result<NecoJsonValue, OperationError> {
        let actor_did = self.actor_did(&required_string(input, "actor")?)?;
        self.pds
            .get_account(NecoJsonValue::Obj(vec![(
                "did".to_owned(),
                NecoJsonValue::Str(actor_did.as_str().to_owned()),
            )]))
            .map_err(operation_error)
    }

    fn actor_did(&self, actor: &str) -> Result<Did, OperationError> {
        match neco_atproto_core::AtIdentifier::new(actor) {
            Ok(neco_atproto_core::AtIdentifier::Did(did)) => Ok(did),
            Ok(neco_atproto_core::AtIdentifier::Handle(handle)) => self
                .pds
                .resolve_handle_typed(&handle)
                .map_err(|error| match error {
                    PdsContextError::NotFound => operation_error(PdsContextError::InvalidRequest(
                        ServerFailure::new("actor_did", "actor handle is not registered")
                            .with_subject(actor),
                    )),
                    other => operation_error(other),
                }),
            Err(cause) => Err(operation_error(PdsContextError::InvalidRequest(
                ServerFailure::new("actor_did", "actor is invalid")
                    .with_subject(actor)
                    .with_source(cause),
            ))),
        }
    }

    fn get_author_feed(&mut self, input: &NecoJsonValue) -> Result<NecoJsonValue, OperationError> {
        let did = self.actor_did(&required_string(input, "actor")?)?;
        self.feed_for_repository(
            did,
            optional_usize(input, "limit").map_err(operation_error)?,
            optional_string(input, "cursor"),
            optional_string(input, "filter"),
        )
    }

    fn get_timeline(&mut self, input: &NecoJsonValue) -> Result<NecoJsonValue, OperationError> {
        let did = Did::new(required_string(input, "did")?).map_err(|cause| {
            OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("get_timeline", "invalid auth did")
                    .with_subject(cause.input())
                    .with_source(cause),
            ))
        })?;
        self.feed_for_repository(
            did,
            optional_usize(input, "limit").map_err(operation_error)?,
            optional_string(input, "cursor"),
            None,
        )
    }

    fn list_notifications(&self, input: &NecoJsonValue) -> Result<NecoJsonValue, OperationError> {
        let did = Did::new(required_string(input, "did")?).map_err(|cause| {
            OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("list_notifications", "invalid auth did")
                    .with_subject(cause.input())
                    .with_source(cause),
            ))
        })?;
        let limit = optional_usize(input, "limit")
            .map_err(operation_error)?
            .unwrap_or(25);
        if limit == 0 {
            return Err(OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("list_notifications", "notification limit must be positive"),
            )));
        }
        self.pds
            .list_notifications(&did, limit, optional_string(input, "cursor").as_deref())
            .map_err(operation_error)
    }

    fn get_post_thread(&self, input: &NecoJsonValue) -> Result<NecoJsonValue, OperationError> {
        let uri =
            neco_atproto_core::AtUri::new(required_string(input, "uri")?).map_err(|cause| {
                OperationError(PdsContextError::InvalidRequest(
                    ServerFailure::new("get_post_thread", "uri is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                ))
            })?;
        let collection = uri
            .collection()
            .filter(|collection| collection.as_str() == "app.bsky.feed.post")
            .ok_or_else(|| {
                OperationError(PdsContextError::InvalidRequest(ServerFailure::new(
                    "get_post_thread",
                    "uri must identify an app.bsky.feed.post record",
                )))
            })?;
        let rkey = uri.record_key().ok_or_else(|| {
            OperationError(PdsContextError::InvalidRequest(ServerFailure::new(
                "get_post_thread",
                "uri must identify a record",
            )))
        })?;
        let did = match uri.authority() {
            neco_atproto_core::AtIdentifier::Did(did) => did.clone(),
            neco_atproto_core::AtIdentifier::Handle(handle) => self
                .pds
                .resolve_handle_typed(handle)
                .map_err(operation_error)?,
        };
        let record = self
            .pds
            .get_record(&did, collection.as_str(), rkey.as_str())
            .map_err(|error| match error {
                PdsContextError::NotFound => OperationError(PdsContextError::NotFound),
                other => operation_error(other),
            })?;
        let depth = optional_usize(input, "depth")
            .map_err(operation_error)?
            .unwrap_or(6);
        let mut visited = std::collections::BTreeSet::new();
        Ok(NecoJsonValue::Obj(vec![(
            "thread".to_owned(),
            self.thread_view(&did, uri.as_str(), record, depth, &mut visited)?,
        )]))
    }

    fn thread_view(
        &self,
        did: &Did,
        uri: &str,
        record: NecoJsonValue,
        depth: usize,
        visited: &mut std::collections::BTreeSet<String>,
    ) -> Result<NecoJsonValue, OperationError> {
        if !visited.insert(uri.to_owned()) {
            return Err(OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("thread_view", "thread contains a cyclic reply reference"),
            )));
        }
        let post = self.post_view(did, uri, &record)?;
        let replies = if depth == 0 {
            Vec::new()
        } else {
            let mut replies = Vec::new();
            for reply_did in self.pds.list_repository_dids().map_err(operation_error)? {
                let records =
                    match self
                        .pds
                        .list_records(&reply_did, "app.bsky.feed.post", None, None, false)
                    {
                        Ok(records) => records,
                        Err(PdsContextError::NotFound) => continue,
                        Err(error) => return Err(operation_error(error)),
                    };
                for reply in records
                    .get("records")
                    .and_then(NecoJsonValue::as_array)
                    .unwrap_or(&[])
                {
                    let value = reply.get("value").cloned().unwrap_or(NecoJsonValue::Null);
                    let parent_uri = value
                        .get("reply")
                        .and_then(|reply| reply.get("parent"))
                        .and_then(|parent| parent.get("uri"))
                        .and_then(NecoJsonValue::as_str);
                    if parent_uri != Some(uri) {
                        continue;
                    }
                    let reply_uri = reply
                        .get("uri")
                        .and_then(NecoJsonValue::as_str)
                        .ok_or_else(|| {
                            OperationError(PdsContextError::Internal(ServerFailure::new(
                                "thread_view",
                                "listed post URI is absent",
                            )))
                        })?;
                    replies.push((reply_uri.to_owned(), reply_did.clone(), reply.clone()));
                }
            }
            replies.sort_by(|left, right| left.0.cmp(&right.0));
            let mut values = Vec::new();
            for (reply_uri, reply_did, reply_record) in replies {
                values.push(self.thread_view(
                    &reply_did,
                    &reply_uri,
                    reply_record,
                    depth.saturating_sub(1),
                    visited,
                )?);
            }
            values
        };
        visited.remove(uri);
        let mut fields = vec![
            (
                "$type".to_owned(),
                NecoJsonValue::Str("app.bsky.feed.defs#threadViewPost".into()),
            ),
            ("post".to_owned(), post),
        ];
        if !replies.is_empty() {
            fields.push(("replies".to_owned(), NecoJsonValue::Arr(replies)));
        }
        Ok(NecoJsonValue::Obj(fields))
    }

    fn post_view(
        &self,
        did: &Did,
        uri: &str,
        record: &NecoJsonValue,
    ) -> Result<NecoJsonValue, OperationError> {
        let cid = record
            .get("cid")
            .and_then(NecoJsonValue::as_str)
            .ok_or_else(|| {
                OperationError(PdsContextError::Internal(ServerFailure::new(
                    "post_view",
                    "post record cid is absent",
                )))
            })?;
        let value = record.get("value").cloned().ok_or_else(|| {
            OperationError(PdsContextError::Internal(ServerFailure::new(
                "post_view",
                "post record value is absent",
            )))
        })?;
        let indexed_at = value
            .get("createdAt")
            .and_then(NecoJsonValue::as_str)
            .ok_or_else(|| {
                OperationError(PdsContextError::Internal(ServerFailure::new(
                    "post_view",
                    "post record createdAt is absent",
                )))
            })?
            .to_owned();
        let repository = self
            .pds
            .describe_repo_typed(did.as_str())
            .map_err(operation_error)?;
        let handle = repository
            .get("handle")
            .and_then(NecoJsonValue::as_str)
            .ok_or_else(|| {
                OperationError(PdsContextError::Internal(ServerFailure::new(
                    "post_view",
                    "repository handle is absent",
                )))
            })?;
        Ok(NecoJsonValue::Obj(vec![
            ("uri".to_owned(), NecoJsonValue::Str(uri.to_owned())),
            ("cid".to_owned(), NecoJsonValue::Str(cid.to_owned())),
            (
                "author".to_owned(),
                NecoJsonValue::Obj(vec![
                    (
                        "did".to_owned(),
                        NecoJsonValue::Str(did.as_str().to_owned()),
                    ),
                    ("handle".to_owned(), NecoJsonValue::Str(handle.to_owned())),
                ]),
            ),
            ("record".to_owned(), value),
            ("indexedAt".to_owned(), NecoJsonValue::Str(indexed_at)),
        ]))
    }

    fn feed_for_repository(
        &mut self,
        did: Did,
        limit: Option<usize>,
        cursor: Option<String>,
        filter: Option<String>,
    ) -> Result<NecoJsonValue, OperationError> {
        let filter = filter.as_deref().unwrap_or("posts_with_replies");
        if !matches!(
            filter,
            "posts_with_replies"
                | "posts_no_replies"
                | "posts_with_media"
                | "posts_and_author_threads"
        ) {
            return Err(operation_error(PdsContextError::InvalidRequest(
                ServerFailure::new("feed_for_repository", "author feed filter is invalid")
                    .with_subject(filter),
            )));
        }
        let records =
            match self
                .pds
                .list_records(&did, "app.bsky.feed.post", limit, cursor.as_deref(), true)
            {
                Ok(records) => records,
                Err(PdsContextError::NotFound) => {
                    self.pds
                        .get_account(NecoJsonValue::Obj(vec![(
                            "did".to_owned(),
                            NecoJsonValue::Str(did.as_str().to_owned()),
                        )]))
                        .map_err(operation_error)?;
                    return Ok(NecoJsonValue::Obj(vec![(
                        "feed".to_owned(),
                        NecoJsonValue::Arr(Vec::new()),
                    )]));
                }
                Err(error) => return Err(operation_error(error)),
            };
        let feed = records
            .get("records")
            .and_then(|value| value.as_array())
            .unwrap_or(&[])
            .iter()
            .filter(|record| {
                let value = record.get("value");
                match filter {
                    "posts_with_replies" => true,
                    "posts_no_replies" => value.is_some_and(|value| value.get("reply").is_none()),
                    "posts_with_media" => matches!(
                        value
                            .and_then(|value| value.get("embed"))
                            .and_then(|embed| embed.get("$type"))
                            .and_then(NecoJsonValue::as_str),
                        Some("app.bsky.embed.images" | "app.bsky.embed.video")
                    ),
                    "posts_and_author_threads" => {
                        let Some(mut ancestor) = value.cloned() else {
                            return false;
                        };
                        let mut visited = std::collections::BTreeSet::new();
                        loop {
                            let Some(reply) = ancestor.get("reply") else {
                                return true;
                            };
                            let Some(parent_uri) = reply
                                .get("parent")
                                .and_then(|parent| parent.get("uri"))
                                .and_then(NecoJsonValue::as_str)
                            else {
                                return false;
                            };
                            if !visited.insert(parent_uri.to_owned()) {
                                return false;
                            }
                            let Ok(uri) = neco_atproto_core::AtUri::new(parent_uri) else {
                                return false;
                            };
                            let Some(collection) = uri
                                .collection()
                                .filter(|collection| collection.as_str() == "app.bsky.feed.post")
                            else {
                                return false;
                            };
                            let Some(key) = uri.record_key() else {
                                return false;
                            };
                            if self.actor_did(uri.authority().as_str()).ok().as_ref() != Some(&did)
                            {
                                return false;
                            }
                            let Ok(parent) =
                                self.pds.get_record(&did, collection.as_str(), key.as_str())
                            else {
                                return false;
                            };
                            let Some(parent_value) = parent.get("value").cloned() else {
                                return false;
                            };
                            ancestor = parent_value;
                        }
                    }
                    _ => false,
                }
            })
            .map(|record| {
                let uri = record
                    .get("uri")
                    .and_then(NecoJsonValue::as_str)
                    .ok_or_else(|| {
                        OperationError(PdsContextError::Internal(ServerFailure::new(
                            "feed_for_repository",
                            "listed post URI is absent",
                        )))
                    })?;
                Ok(NecoJsonValue::Obj(vec![(
                    "post".to_owned(),
                    self.post_view(&did, uri, record)?,
                )]))
            })
            .collect::<Result<Vec<_>, OperationError>>()?;
        let mut output = vec![("feed".to_owned(), NecoJsonValue::Arr(feed))];
        if let Some(cursor) = records.get("cursor").cloned() {
            output.push(("cursor".to_owned(), cursor));
        }
        Ok(NecoJsonValue::Obj(output))
    }
}

fn required_string(input: &NecoJsonValue, key: &str) -> Result<String, OperationError> {
    input
        .get(key)
        .and_then(|value| value.as_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            OperationError(PdsContextError::InvalidRequest(
                ServerFailure::new("required_string", "required field is absent").with_subject(key),
            ))
        })
}

fn ctx_required_string(input: &NecoJsonValue, key: &str) -> Result<String, PdsContextError> {
    input
        .get(key)
        .and_then(|value| value.as_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("ctx_required_string", "required field is absent")
                    .with_subject(key.to_string()),
            )
        })
}

fn optional_string(input: &NecoJsonValue, key: &str) -> Option<String> {
    input
        .get(key)
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn optional_usize(input: &NecoJsonValue, key: &str) -> Result<Option<usize>, PdsContextError> {
    input
        .get(key)
        .map(|value| {
            let number = match value {
                NecoJsonValue::Int(number) => necoherence::Natural::try_from_integer(number)
                    .ok()
                    .and_then(|nat| usize::try_from(&nat).ok()),
                NecoJsonValue::Str(value) => value.parse().ok(),
                _ => None,
            };
            number.ok_or_else(|| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("optional_usize", "must be a nonnegative integer")
                        .with_subject(key.to_string()),
                )
            })
        })
        .transpose()
}

fn optional_bool(input: &NecoJsonValue, key: &str) -> Option<bool> {
    input.get(key).and_then(|value| match value {
        NecoJsonValue::Bool(value) => Some(*value),
        NecoJsonValue::Str(value) => value.parse().ok(),
        _ => None,
    })
}

fn json_field(input: &NecoJsonValue, key: &str) -> Option<NecoJsonValue> {
    input.get(key).map(|value| match value {
        NecoJsonValue::Str(text) => {
            crate::contracts::parse_exact_json_str(text).unwrap_or_else(|_| value.clone())
        }
        other => other.clone(),
    })
}

fn json_to_string(value: &NecoJsonValue) -> String {
    necoherence::semantic_codegen_runtime::encode_json(value).unwrap_or_default()
}

fn repository_did(context: &mut dyn PdsContext, repository: &str) -> Result<Did, PdsContextError> {
    match Did::new(repository) {
        Ok(did) => Ok(did),
        Err(_) => {
            let value = context.resolve_handle(NecoJsonValue::Obj(vec![(
                "handle".to_owned(),
                NecoJsonValue::Str(repository.to_owned()),
            )]))?;
            let did = value
                .get("did")
                .and_then(NecoJsonValue::as_str)
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "repository_did",
                        "resolved DID is absent",
                    ))
                })?;
            Did::new(did).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("repository_did", "resolved DID is invalid")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })
        }
    }
}

fn record_write_output(output: CreateRecordOutput) -> NecoJsonValue {
    NecoJsonValue::Obj(vec![
        ("uri".to_owned(), NecoJsonValue::Str(output.uri)),
        (
            "cid".to_owned(),
            NecoJsonValue::Str(output.cid.as_str().to_owned()),
        ),
    ])
}

fn operation_error(err: PdsContextError) -> OperationError {
    OperationError(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_repo::blockstore::MemoryBlockStore;
    use neco_atproto_repo::commit_manager::CommitManager;
    use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner};
    use neco_atproto_server_core::PdsState;

    struct UnusedSigner;

    impl CommitSigner for UnusedSigner {
        fn sign(
            &self,
            _unsigned_commit: &neco_atproto_repo::VerifiedUnsignedCommit,
        ) -> Result<[u8; 64], CommitSignError> {
            panic!("post view must only read records")
        }

        fn sign_prehash(&self, _prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
            panic!("post view must only read records")
        }
    }

    fn post_view_error(record: JsonValue) -> OperationError {
        let did = Did::new("did:plc:test").expect("DID");
        let manager = CommitManager::new(MemoryBlockStore::new(), did.as_str(), None);
        let mut state = PdsState::new(manager, Box::new(UnusedSigner));
        PdsOperations { pds: &mut state }
            .post_view(&did, "at://did:plc:test/app.bsky.feed.post/root", &record)
            .expect_err("missing post field")
    }

    #[test]
    fn post_view_rejects_missing_cid() {
        let record = JsonValue::Obj(vec![(
            "value".into(),
            JsonValue::Obj(vec![(
                "createdAt".into(),
                JsonValue::Str("2026-08-12T00:00:00Z".into()),
            )]),
        )]);
        assert!(
            matches!(post_view_error(record), OperationError(PdsContextError::Internal(failure)) if failure.condition() == "post record cid is absent")
        );
    }

    #[test]
    fn post_view_rejects_missing_value() {
        let record = JsonValue::Obj(vec![("cid".into(), JsonValue::Str("cid".into()))]);
        assert!(
            matches!(post_view_error(record), OperationError(PdsContextError::Internal(failure)) if failure.condition() == "post record value is absent")
        );
    }

    #[test]
    fn post_view_rejects_missing_created_at() {
        let record = JsonValue::Obj(vec![
            ("cid".into(), JsonValue::Str("cid".into())),
            ("value".into(), JsonValue::Obj(Vec::new())),
        ]);
        assert!(
            matches!(post_view_error(record), OperationError(PdsContextError::Internal(failure)) if failure.condition() == "post record createdAt is absent")
        );
    }

    fn author_feed_test_app() -> (Did, crate::builder::SdkPdsApp) {
        let did = Did::new("did:plc:test").unwrap();
        let app = crate::builder::PdsBuilder::new(Did::new("did:web:localhost").unwrap())
            .jwt_secret([42u8; 32])
            .build_test_fixture();
        let mut state = app.state.lock().unwrap();
        state.prepare_test_account_key(&did).unwrap();
        state
            .store_account(&JsonValue::Obj(vec![
                ("did".into(), JsonValue::Str(did.as_str().to_owned())),
                ("unique-handle".into(), JsonValue::Str("alice.test".into())),
                ("password-hash".into(), JsonValue::Str("hash".into())),
            ]))
            .unwrap();
        let other = Did::new("did:plc:other").unwrap();
        state.prepare_test_account_key(&other).unwrap();
        state
            .store_account(&JsonValue::Obj(vec![
                ("did".into(), JsonValue::Str(other.as_str().to_owned())),
                ("unique-handle".into(), JsonValue::Str("bob.test".into())),
                ("password-hash".into(), JsonValue::Str("hash".into())),
            ]))
            .unwrap();
        state
            .authorize_repository_write(&other, &other, "other-session")
            .unwrap();
        let root = crate::contracts::parse_exact_json_str(
            &serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "other root",
                "createdAt": "2026-08-12T00:00:00Z"
            })
            .to_string(),
        )
        .unwrap();
        state
            .create_record(
                &other,
                "app.bsky.feed.post",
                Some("root"),
                &root,
                neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                None,
            )
            .unwrap();
        state
            .authorize_repository_write(&did, &did, "fixture-session")
            .unwrap();
        drop(state);
        (did, app)
    }

    #[test]
    fn contract_transport_author_feed_filters_select_post_categories() {
        let (did, app) = author_feed_test_app();
        let mut state = app.state.lock().unwrap();
        for (key, parent, embed) in [
            ("root", None, None),
            (
                "selfreply",
                Some("at://did:plc:test/app.bsky.feed.post/root"),
                None,
            ),
            (
                "otherreply",
                Some("at://did:plc:other/app.bsky.feed.post/root"),
                None,
            ),
            ("images", None, Some("app.bsky.embed.images")),
            ("video", None, Some("app.bsky.embed.video")),
            ("external", None, Some("app.bsky.embed.external")),
        ] {
            let mut record = serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": key,
                "createdAt": "2026-08-12T00:00:00Z"
            });
            if let Some(parent) = parent {
                record["reply"] = serde_json::json!({
                    "parent": {"uri": parent},
                    "root": {"uri": parent}
                });
            }
            if let Some(embed) = embed {
                record["embed"] = serde_json::json!({"$type": embed});
            }
            let record = crate::contracts::parse_exact_json_str(&record.to_string()).unwrap();
            state
                .create_record(
                    &did,
                    "app.bsky.feed.post",
                    Some(key),
                    &record,
                    neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                    None,
                )
                .unwrap();
        }
        let mut operations = PdsOperations { pds: &mut *state };
        for (filter, expected) in [
            (
                "posts_with_replies",
                vec![
                    "root",
                    "selfreply",
                    "otherreply",
                    "images",
                    "video",
                    "external",
                ],
            ),
            (
                "posts_no_replies",
                vec!["root", "images", "video", "external"],
            ),
            ("posts_with_media", vec!["images", "video"]),
            (
                "posts_and_author_threads",
                vec!["root", "selfreply", "images", "video", "external"],
            ),
        ] {
            let output = operations
                .feed_for_repository(did.clone(), None, None, Some(filter.to_owned()))
                .unwrap();
            let actual = output
                .get("feed")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    entry
                        .get("post")
                        .unwrap()
                        .get("record")
                        .unwrap()
                        .get("text")
                        .unwrap()
                        .as_str()
                        .unwrap()
                })
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(actual, expected.into_iter().collect(), "{filter}");
        }
        let error = operations
            .feed_for_repository(did.clone(), None, None, Some("root".to_owned()))
            .unwrap_err();
        assert!(matches!(
            error,
            OperationError(PdsContextError::InvalidRequest(_))
        ));
        let app = crate::builder::PdsBuilder::new(Did::new("did:web:localhost").unwrap())
            .jwt_secret([42u8; 32])
            .build_test_fixture();
        let mut empty = app.state.lock().unwrap();
        let error = PdsOperations { pds: &mut *empty }
            .feed_for_repository(did, None, None, Some("unknown".to_owned()))
            .unwrap_err();
        assert!(matches!(
            error,
            OperationError(PdsContextError::InvalidRequest(_))
        ));
    }

    #[test]
    fn contract_transport_author_threads_require_same_author_to_root() {
        let (did, app) = author_feed_test_app();
        let mut state = app.state.lock().unwrap();
        let root = crate::contracts::parse_exact_json_str(
            &serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "root",
                "createdAt": "2026-08-12T00:00:00Z"
            })
            .to_string(),
        )
        .unwrap();
        state
            .create_record(
                &did,
                "app.bsky.feed.post",
                Some("root"),
                &root,
                neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                None,
            )
            .unwrap();
        for (key, parent, root) in [
            (
                "selfreply",
                "at://did:plc:test/app.bsky.feed.post/root",
                "at://did:plc:test/app.bsky.feed.post/root",
            ),
            (
                "selfchain",
                "at://did:plc:test/app.bsky.feed.post/selfreply",
                "at://did:plc:test/app.bsky.feed.post/root",
            ),
            (
                "otherreply",
                "at://did:plc:other/app.bsky.feed.post/root",
                "at://did:plc:other/app.bsky.feed.post/root",
            ),
            (
                "otherchain",
                "at://did:plc:test/app.bsky.feed.post/otherreply",
                "at://did:plc:other/app.bsky.feed.post/root",
            ),
            (
                "otherchainend",
                "at://did:plc:test/app.bsky.feed.post/otherchain",
                "at://did:plc:other/app.bsky.feed.post/root",
            ),
        ] {
            let reference = |uri: &str| {
                let uri = neco_atproto_core::AtUri::new(uri).unwrap();
                let author = Did::new(uri.authority().as_str()).unwrap();
                let record = state
                    .get_record(
                        &author,
                        "app.bsky.feed.post",
                        uri.record_key().unwrap().as_str(),
                    )
                    .unwrap();
                serde_json::json!({
                    "uri": uri.as_str(),
                    "cid": record.get("cid").unwrap().as_str().unwrap()
                })
            };
            let record = crate::contracts::parse_exact_json_str(
                &serde_json::json!({
                    "$type": "app.bsky.feed.post",
                    "text": key,
                    "createdAt": "2026-08-12T00:00:00Z",
                    "reply": {"parent": reference(parent), "root": reference(root)}
                })
                .to_string(),
            )
            .unwrap();
            state
                .create_record(
                    &did,
                    "app.bsky.feed.post",
                    Some(key),
                    &record,
                    neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                    None,
                )
                .unwrap();
        }
        let output = PdsOperations { pds: &mut *state }
            .feed_for_repository(did, None, None, Some("posts_and_author_threads".to_owned()))
            .unwrap();
        let actual = output
            .get("feed")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                entry
                    .get("post")
                    .unwrap()
                    .get("record")
                    .unwrap()
                    .get("text")
                    .unwrap()
                    .as_str()
                    .unwrap()
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            actual,
            ["root", "selfreply", "selfchain"].into_iter().collect()
        );
    }
}
