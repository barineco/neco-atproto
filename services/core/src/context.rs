//! PDS 操作が保存処理へアクセスする共通インターフェース。
//! `PdsContext` は具体的な保存型を公開 API へ露出させず、
//! record・account・認証情報・blob の入出力と失敗を一つの型面で表す。

use std::any::{Any, TypeId};

use neco_atproto_core::{Cid, Did, Handle, Nsid, RecordKey, Tid};
use neco_atproto_repo::commit_manager::{RecordSchemaValidator, ValidateMode};
use necoherence::exact_json::JsonValue;

/// `create_record` 系操作の戻り値。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRecordOutput {
    /// `at://<did>/<collection>/<rkey>` 形式の record URI。
    pub uri: String,
    /// 書き込まれた record block の CID。
    pub cid: Cid,
}

/// Lexicon validation requested by `applyWrites`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyWritesValidation {
    KnownLexicons,
    Required,
    Disabled,
}

/// One typed mutation in an `applyWrites` transaction.
#[derive(Debug, Clone, PartialEq)]
pub enum ApplyWrite {
    Create {
        collection: Nsid,
        rkey: Option<RecordKey>,
        value: JsonValue,
    },
    Update {
        collection: Nsid,
        rkey: RecordKey,
        value: JsonValue,
    },
    Delete {
        collection: Nsid,
        rkey: RecordKey,
    },
}

/// Fully decoded `applyWrites` input.
#[derive(Debug, PartialEq)]
pub struct ApplyWritesInput {
    pub repo: Did,
    pub validate: ApplyWritesValidation,
    pub writes: Vec<ApplyWrite>,
    pub swap_commit: Option<Cid>,
}

/// Commit metadata returned by repository writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitMeta {
    pub cid: Cid,
    pub rev: Tid,
}

/// Validation observation for a created or updated record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyWriteValidationStatus {
    Valid,
    Unknown,
}

/// Result for one applied mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyWriteResult {
    Create {
        uri: String,
        cid: Cid,
        validation: ApplyWriteValidationStatus,
    },
    Update {
        uri: String,
        cid: Cid,
        validation: ApplyWriteValidationStatus,
    },
    Delete,
}

/// Optional fields in a successful `applyWrites` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyWritesOutput {
    pub commit: Option<CommitMeta>,
    pub results: Option<Vec<ApplyWriteResult>>,
}

/// Typed `sync.getRecord` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncGetRecordInput {
    pub did: Did,
    pub collection: Nsid,
    pub rkey: RecordKey,
}

/// Expected observation represented by a `sync.getRecord` CAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordProofOutcome {
    Inclusion(Cid),
    Exclusion,
}

/// Typed failures shared by the write and proof routes.
#[derive(Debug)]
pub enum RepositoryOperationFailure {
    EmptyWrites,
    InvalidSwap {
        expected: Option<Cid>,
        actual: Option<Cid>,
    },
    Context(PdsContextError),
    RepoNotFound,
    RecordNotFound,
    SigningFailed,
    StorageFailed,
}

/// `upload_blob` の戻り値。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadBlobOutput {
    /// blob の CID (raw codec)。
    pub cid: Cid,
    /// blob bytes 数。
    pub size: usize,
    /// MIME type (例: `image/png`)。
    pub mime: String,
}

/// `create_account` 系操作の戻り値。account 発行 + token pair。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateAccountOpOutput {
    /// 発行された did:plc。
    pub did: Did,
    /// access JWT。
    pub access_jwt: String,
    /// refresh JWT。
    pub refresh_jwt: String,
}

/// `issue_session_pair` の戻り値 (createSession / refreshSession で使う)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPair {
    /// access JWT。
    pub access_jwt: String,
    /// refresh JWT。
    pub refresh_jwt: String,
}

#[derive(Debug)]
pub struct ServerFailure {
    operation: &'static str,
    condition: &'static str,
    subject: Option<String>,
    operand_path: Box<[String]>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
    witness: Option<String>,
}

impl ServerFailure {
    pub fn new(operation: &'static str, condition: &'static str) -> Self {
        Self {
            operation,
            condition,
            subject: None,
            operand_path: Box::new([]),
            source: None,
            witness: None,
        }
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    pub fn with_operand_path(
        mut self,
        operand_path: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.operand_path = operand_path
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        self
    }

    pub fn with_source(
        mut self,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        self.source = Some(source.into());
        self
    }

    pub fn with_witness(mut self, witness: impl Into<String>) -> Self {
        self.witness = Some(witness.into());
        self
    }

    pub fn operation(&self) -> &'static str {
        self.operation
    }

    pub fn condition(&self) -> &'static str {
        self.condition
    }

    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    pub fn operand_path(&self) -> &[String] {
        &self.operand_path
    }

    pub fn witness(&self) -> Option<&str> {
        self.witness.as_deref()
    }
}

impl std::fmt::Display for ServerFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.operation, self.condition)?;
        if let Some(subject) = &self.subject {
            write!(f, ": {subject}")?;
        }
        if let Some(witness) = &self.witness {
            write!(f, " ({witness})")?;
        }
        if let Some(source) = &self.source {
            write!(f, ": {source}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ServerFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

/// 招待コードの拒否理由と対象。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteCodeRejection {
    Missing { did: String },
    NotFound { code: String },
    Disabled { code: String },
    Exhausted { code: String },
}

impl InviteCodeRejection {
    pub fn client_message(&self) -> &'static str {
        match self {
            Self::Missing { .. } => "invite code is required",
            Self::NotFound { .. } => "invite code not found",
            Self::Disabled { .. } => "invite code is disabled",
            Self::Exhausted { .. } => "invite code has no remaining uses",
        }
    }
}

impl core::fmt::Display for InviteCodeRejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.client_message())
    }
}

/// `PdsContext` trait のエラー。`xrpc::XrpcErrorResponse` への変換は
/// consumer 側の責務 (xrpc 依存をこの crate に持たせないため)。
#[derive(Debug)]
pub enum PdsContextError {
    /// 該当 record / account / blob が存在しない。
    NotFound,
    /// 認証はあるが操作権限がない。
    Forbidden,
    ForbiddenWithSource(ServerFailure),
    /// 認証情報が不正、または未提供。
    Unauthorized,
    UnauthorizedWithSource(ServerFailure),
    /// 入力 JSON / パラメータが lexicon に違反、または validation 失敗。
    InvalidRequest(ServerFailure),
    /// 招待コードが未指定・不存在・無効化済み・使用回数枯渇のいずれか。
    InvalidInviteCode(InviteCodeRejection),
    /// 一時的な障害 (DB / 外部サービス)。retry 可能性あり。
    Unavailable(ServerFailure),
    /// 内部不変条件違反。retry しても直らない。
    Internal(ServerFailure),
}

impl core::fmt::Display for PdsContextError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::Forbidden => write!(f, "forbidden"),
            Self::ForbiddenWithSource(msg) => write!(f, "forbidden: {msg}"),
            Self::Unauthorized => write!(f, "unauthorized"),
            Self::UnauthorizedWithSource(msg) => write!(f, "unauthorized: {msg}"),
            Self::InvalidRequest(msg) => write!(f, "invalid request: {msg}"),
            Self::InvalidInviteCode(msg) => write!(f, "{msg}"),
            Self::Unavailable(msg) => write!(f, "service unavailable: {msg}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for PdsContextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ForbiddenWithSource(failure)
            | Self::UnauthorizedWithSource(failure)
            | Self::InvalidRequest(failure)
            | Self::Unavailable(failure)
            | Self::Internal(failure) => Some(failure),
            _ => None,
        }
    }
}

/// `createAccount` の input パラメータ。`PdsContext::create_account_op` で使う。
#[derive(Debug, Clone)]
pub struct CreateAccountParams<'a> {
    /// 希望 handle (例: `alice.test`)。
    pub handle: &'a Handle,
    /// 平文 password (内部で argon2 hash される)。
    pub password: &'a str,
    /// 任意 email。
    pub email: Option<&'a str>,
    /// 任意 client-supplied な PLC operation。未指定なら server 側で生成する。
    pub plc_op: Option<&'a JsonValue>,
}

/// `createSession` の identifier。
#[derive(Debug, Clone)]
pub struct SessionIdentifier<'a> {
    /// handle・DID・email のいずれか。lexicon は AT identifier 形式。
    pub identifier: &'a str,
    /// 平文 password。
    pub password: &'a str,
}

/// PDS ルートの共通 context trait。全 method は同期で、引数/戻り値は
/// `JsonValue` か wrapper 型のみを扱う。内部 state へのアクセスは
/// `extension::<T>()` 経由。
pub trait PdsContext: Send + Sync {
    /// repo に record を書き込む。未指定なら server が TID を生成する。
    /// `Forbidden` (権限なし) と `InvalidRequest` (JSON 不正) を返しうる。
    fn create_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: Option<&str>,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError>;

    /// repo から record を 1 件取得する。`NotFound` を返しうる。
    fn get_record(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<JsonValue, PdsContextError>;

    /// repo の record を 1 件更新する。`swap_record` / `swap_commit` の検証は
    /// 実装に委ねる。
    fn put_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        record: &JsonValue,
        validate_mode: ValidateMode,
        validator: Option<&dyn RecordSchemaValidator>,
    ) -> Result<CreateRecordOutput, PdsContextError>;

    /// repo から record を 1 件削除する。
    fn delete_record(
        &mut self,
        repo: &Did,
        collection: &str,
        rkey: &str,
    ) -> Result<(), PdsContextError>;

    /// repo の record を listing する (cursor によるページング)。
    fn list_records(
        &self,
        repo: &Did,
        collection: &str,
        limit: Option<usize>,
        cursor: Option<&str>,
        reverse: bool,
    ) -> Result<JsonValue, PdsContextError>;

    /// ローカル PDS が保持する repository DID を列挙する。
    fn list_repository_dids(&self) -> Result<Vec<Did>, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "list_repository_dids",
            "repository enumeration is unavailable",
        )))
    }

    /// account DID の notification page を返す。
    fn list_notifications(
        &self,
        _did: &Did,
        _limit: usize,
        _cursor: Option<&str>,
    ) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "list_notifications",
            "notification listing is unavailable",
        )))
    }

    /// blob を upload して CID を返す。
    fn upload_blob_typed(
        &mut self,
        data: &[u8],
        mime: &str,
    ) -> Result<UploadBlobOutput, PdsContextError>;

    /// CID を指定して blob bytes を取得する。
    fn get_blob_typed(&self, cid: &Cid) -> Result<Vec<u8>, PdsContextError>;

    /// handle から DID を解決する (secondary index 経由)。
    fn resolve_handle_typed(&self, handle: &Handle) -> Result<Did, PdsContextError>;

    /// アカウントを作成する。
    fn create_account_op(
        &mut self,
        _params: CreateAccountParams<'_>,
    ) -> Result<CreateAccountOpOutput, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "create_account_op",
            "replaced by synth chain",
        )))
    }

    /// `createSession` の本体。
    fn issue_session_pair_typed(
        &mut self,
        _identifier: SessionIdentifier<'_>,
    ) -> Result<SessionPair, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "issue_session_pair_typed",
            "replaced by synth chain",
        )))
    }

    /// セッションを更新する。
    fn refresh_session_pair(
        &mut self,
        _refresh_token: &str,
    ) -> Result<SessionPair, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "refresh_session_pair",
            "replaced by synth chain",
        )))
    }

    fn delete_session(&mut self, _refresh_token: &str) -> Result<(), PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "delete_session",
            "replaced by synth chain",
        )))
    }

    fn get_session(&self, _access_token: &str) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "get_session",
            "replaced by synth chain",
        )))
    }

    /// `validate_handle` bridge。
    fn validate_handle(&mut self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "validate_handle",
            "not implemented",
        )))
    }

    /// `check_handle_uniqueness` bridge。
    fn check_handle_uniqueness(&mut self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "check_handle_uniqueness",
            "not implemented",
        )))
    }

    /// `generate_did` bridge。
    fn generate_did(&mut self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "generate_did",
            "not implemented",
        )))
    }

    /// `hash` bridge。
    fn hash(&mut self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "hash",
            "not implemented",
        )))
    }

    /// `create_account` bridge。
    fn create_account(&mut self, _input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "create_account",
            "not implemented",
        )))
    }

    /// `store_account` bridge。
    fn store_account(&mut self, _input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "store_account",
            "not implemented",
        )))
    }

    /// 招待コードの事前検証を行う。
    fn verify_invite_code(&self, code: Option<&str>) -> Result<(), PdsContextError>;

    /// `validate_credentials` bridge。
    fn validate_credentials(&mut self, _input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "validate_credentials",
            "not implemented",
        )))
    }

    /// `get_session_info` bridge。query (read-only) のため `&self`。
    fn get_session_info(&self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "get_session_info",
            "not implemented",
        )))
    }

    /// `issue_session_pair` bridge。
    fn issue_session_pair(&mut self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "issue_session_pair",
            "not implemented",
        )))
    }

    /// `issue_session_pair_for_did` bridge。
    fn issue_session_pair_for_did(
        &mut self,
        _input: &JsonValue,
    ) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "issue_session_pair_for_did",
            "not implemented",
        )))
    }

    /// `delete_sessions_for_did` bridge。
    fn delete_sessions_for_did(
        &mut self,
        _input: &JsonValue,
    ) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "delete_sessions_for_did",
            "not implemented",
        )))
    }

    /// `get_session_account_json` bridge。
    fn get_session_account_json(
        &mut self,
        _input: &JsonValue,
    ) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "get_session_account_json",
            "not implemented",
        )))
    }

    /// `get_account` bridge。
    fn get_account(&mut self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "get_account",
            "not implemented",
        )))
    }

    /// `describeRepo` の本体。repo の identity と collection 一覧を返す。
    fn describe_repo_typed(&self, repo: &str) -> Result<JsonValue, PdsContextError>;

    /// `describe_server` bridge。query (read-only) のため `&self` で受ける。
    fn describe_server(&self, _input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "describe_server",
            "not implemented",
        )))
    }

    /// Applies an already decoded mutation batch. JSON decoding belongs to the route adapter.
    fn apply_writes_typed(
        &mut self,
        input: ApplyWritesInput,
    ) -> Result<ApplyWritesOutput, RepositoryOperationFailure>;

    /// Builds a proof CAR rooted at the current signed repository commit.
    fn sync_get_record_typed(
        &self,
        input: &SyncGetRecordInput,
    ) -> Result<(Vec<u8>, RecordProofOutcome), RepositoryOperationFailure>;

    /// `getRepo` の本体。firehose の replay 用に CAR を返す。
    fn get_repo_typed(&self, did: &Did) -> Result<Vec<u8>, PdsContextError>;

    /// `resolve_handle` bridge。query (read-only) のため `&self`。
    fn resolve_handle(&self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "resolve_handle",
            "not implemented",
        )))
    }

    /// `get_blob` bridge。query (read-only) のため `&self`。
    fn get_blob(&self, _input: &JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "get_blob",
            "not implemented",
        )))
    }

    /// `get_repo` bridge。query (read-only) のため `&self`。
    fn get_repo(&self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "get_repo",
            "not implemented",
        )))
    }

    /// `upload_blob` bridge。
    fn upload_blob(&mut self, _input: JsonValue) -> Result<JsonValue, PdsContextError> {
        Err(PdsContextError::Internal(ServerFailure::new(
            "upload_blob",
            "not implemented",
        )))
    }

    /// 任意の型を `TypeId` 単位で取り出す (immutable)。複数の拡張が共存する
    /// 場合、各々が独自の struct を `TypeId` 単位で登録する。
    fn extension(&self, type_id: TypeId) -> Option<&(dyn Any + Send + Sync)>;

    /// 任意の型を `TypeId` 単位で取り出す (mutable)。
    fn extension_mut(&mut self, type_id: TypeId) -> Option<&mut (dyn Any + Send + Sync)>;
}

pub trait PdsContextTypedExt: PdsContext {
    /// typed ルート向けの `issue_session_pair` 本体。
    fn issue_session_pair(
        &mut self,
        identifier: SessionIdentifier<'_>,
    ) -> Result<SessionPair, PdsContextError> {
        PdsContext::issue_session_pair_typed(self, identifier)
    }

    /// typed ルート向けの `resolve_handle` 本体。
    fn resolve_handle(&self, handle: &Handle) -> Result<Did, PdsContextError> {
        PdsContext::resolve_handle_typed(self, handle)
    }

    /// typed ルート向けの `get_blob` 本体。
    fn get_blob(&self, cid: &Cid) -> Result<Vec<u8>, PdsContextError> {
        PdsContext::get_blob_typed(self, cid)
    }

    /// typed ルート向けの `get_repo` 本体。
    fn get_repo(&self, did: &Did) -> Result<Vec<u8>, PdsContextError> {
        PdsContext::get_repo_typed(self, did)
    }

    /// typed ルート向けの `upload_blob` 本体。
    fn upload_blob(
        &mut self,
        data: &[u8],
        mime: &str,
    ) -> Result<UploadBlobOutput, PdsContextError> {
        PdsContext::upload_blob_typed(self, data, mime)
    }
}

impl<C: PdsContext + ?Sized> PdsContextTypedExt for C {}

/// 型で指定した拡張値を取得する補助トレイト。
pub trait PdsContextExt: PdsContext {
    /// `T` 型の extension を immutable に取得する。
    fn ext<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.extension(TypeId::of::<T>())
            .and_then(|any| any.downcast_ref::<T>())
    }

    /// `T` 型の extension を mutable に取得する。
    fn ext_mut<T: Any + Send + Sync>(&mut self) -> Option<&mut T> {
        self.extension_mut(TypeId::of::<T>())
            .and_then(|any| any.downcast_mut::<T>())
    }
}

impl<C: PdsContext + ?Sized> PdsContextExt for C {}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyContext;

    impl PdsContext for DummyContext {
        fn create_record(
            &mut self,
            _repo: &Did,
            _collection: &str,
            _rkey: Option<&str>,
            _record: &JsonValue,
            _validate_mode: ValidateMode,
            _validator: Option<&dyn RecordSchemaValidator>,
        ) -> Result<CreateRecordOutput, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn get_record(
            &self,
            _repo: &Did,
            _collection: &str,
            _rkey: &str,
        ) -> Result<JsonValue, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn put_record(
            &mut self,
            _repo: &Did,
            _collection: &str,
            _rkey: &str,
            _record: &JsonValue,
            _validate_mode: ValidateMode,
            _validator: Option<&dyn RecordSchemaValidator>,
        ) -> Result<CreateRecordOutput, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn delete_record(
            &mut self,
            _repo: &Did,
            _collection: &str,
            _rkey: &str,
        ) -> Result<(), PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn list_records(
            &self,
            _repo: &Did,
            _collection: &str,
            _limit: Option<usize>,
            _cursor: Option<&str>,
            _reverse: bool,
        ) -> Result<JsonValue, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn upload_blob_typed(
            &mut self,
            _data: &[u8],
            _mime: &str,
        ) -> Result<UploadBlobOutput, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn get_blob_typed(&self, _cid: &Cid) -> Result<Vec<u8>, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn resolve_handle_typed(&self, _handle: &Handle) -> Result<Did, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn create_account_op(
            &mut self,
            _params: CreateAccountParams<'_>,
        ) -> Result<CreateAccountOpOutput, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn issue_session_pair_typed(
            &mut self,
            _identifier: SessionIdentifier<'_>,
        ) -> Result<SessionPair, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn refresh_session_pair(
            &mut self,
            _refresh_token: &str,
        ) -> Result<SessionPair, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn delete_session(&mut self, _refresh_token: &str) -> Result<(), PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn get_session(&self, _access_token: &str) -> Result<JsonValue, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn describe_repo_typed(&self, _repo: &str) -> Result<JsonValue, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn apply_writes_typed(
            &mut self,
            _input: ApplyWritesInput,
        ) -> Result<ApplyWritesOutput, RepositoryOperationFailure> {
            Err(RepositoryOperationFailure::StorageFailed)
        }

        fn sync_get_record_typed(
            &self,
            _input: &SyncGetRecordInput,
        ) -> Result<(Vec<u8>, RecordProofOutcome), RepositoryOperationFailure> {
            Err(RepositoryOperationFailure::RepoNotFound)
        }

        fn get_repo_typed(&self, _did: &Did) -> Result<Vec<u8>, PdsContextError> {
            Err(PdsContextError::Internal(ServerFailure::new(
                "stub", "stub",
            )))
        }

        fn verify_invite_code(&self, _code: Option<&str>) -> Result<(), PdsContextError> {
            Ok(())
        }

        fn extension(&self, _type_id: TypeId) -> Option<&(dyn Any + Send + Sync)> {
            None
        }

        fn extension_mut(&mut self, _type_id: TypeId) -> Option<&mut (dyn Any + Send + Sync)> {
            None
        }
    }

    #[test]
    fn default_json_bridge_methods_return_not_implemented() {
        let mut ctx = DummyContext;

        assert!(
            matches!(ctx.validate_handle(JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(matches!(
            ctx.check_handle_uniqueness(JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(
            matches!(ctx.generate_did(JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(
            matches!(ctx.hash(JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(
            matches!(ctx.create_account(&JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(
            matches!(ctx.store_account(&JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(
            matches!(ctx.validate_credentials(&JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(
            matches!(ctx.get_session_info(JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(matches!(
            PdsContext::issue_session_pair(&mut ctx, JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(matches!(
            ctx.issue_session_pair_for_did(&JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(matches!(
            ctx.delete_sessions_for_did(&JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(matches!(
            ctx.get_session_account_json(&JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(
            matches!(ctx.get_account(JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
        assert!(matches!(
            PdsContext::describe_server(&ctx, &JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(matches!(
            PdsContext::resolve_handle(&ctx, JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(matches!(
            PdsContext::get_blob(&ctx, &JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(matches!(
            PdsContext::get_repo(&ctx, JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented"));
        assert!(
            matches!(PdsContext::upload_blob(&mut ctx, JsonValue::Null), Err(PdsContextError::Internal(failure)) if failure.condition() == "not implemented")
        );
    }

    #[test]
    fn server_failure_keeps_io_source() {
        use std::error::Error;
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "missing file");
        let failure = ServerFailure::new("read_blob", "blob missing")
            .with_subject("bafy123")
            .with_source(io_err);
        assert_eq!(failure.operation(), "read_blob");
        assert_eq!(failure.condition(), "blob missing");
        assert_eq!(failure.subject(), Some("bafy123"));
        let source = failure
            .source()
            .and_then(|err| err.downcast_ref::<std::io::Error>())
            .expect("std::io::Error source");
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        let rendered = failure.to_string();
        assert!(rendered.contains("read_blob"));
        assert!(rendered.contains("blob missing"));
    }
}
