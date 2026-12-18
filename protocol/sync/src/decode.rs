//! Minimal decode helpers for subscribeRepos messages.

use crate::error::SyncError;
use crate::helper::{SubscribeReposCursor, SubscribeReposKind};
use neco_atproto_core::{Cid, Datetime, Did, Handle, Tid};
use neco_cbor::CborValue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawFrameKind {
    Message(SubscribeReposKind),
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    kind: RawFrameKind,
    payload: Vec<u8>,
}

impl RawFrame {
    pub fn new(kind: RawFrameKind, payload: Vec<u8>) -> Self {
        Self { kind, payload }
    }

    pub fn kind(&self) -> &RawFrameKind {
        &self.kind
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

pub fn split_frame(raw_bytes: &[u8]) -> Result<RawFrame, SyncError> {
    let (header, header_len) = neco_cbor::decode_one(raw_bytes).map_err(SyncError::CborDecode)?;
    let kind = parse_frame_kind(&header)?;
    let payload = raw_bytes
        .get(header_len..)
        .ok_or(SyncError::InvalidFrame("frame payload truncated"))?;
    Ok(RawFrame::new(kind, payload.to_vec()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoOpMetadata {
    action: String,
    path: String,
    cid: Option<Cid>,
    prev: Option<Cid>,
}

impl RepoOpMetadata {
    /// 1 件の repo op metadata を構築する。
    /// `action` は create/update/delete のいずれか。
    pub fn new(
        action: impl Into<String>,
        path: impl Into<String>,
        cid: Option<Cid>,
        prev: Option<Cid>,
    ) -> Self {
        Self {
            action: action.into(),
            path: path.into(),
            cid,
            prev,
        }
    }

    pub fn action(&self) -> &str {
        &self.action
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn cid(&self) -> Option<&Cid> {
        self.cid.as_ref()
    }

    pub fn prev(&self) -> Option<&Cid> {
        self.prev.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitEvent {
    seq: SubscribeReposCursor,
    repo: Did,
    commit: Cid,
    rev: Tid,
    since: Option<Tid>,
    blocks: Vec<u8>,
    ops: Vec<RepoOpMetadata>,
    time: Option<String>,
    too_big: bool,
    rebase: bool,
}

impl CommitEvent {
    /// 1 件の commit event を構築する。encode 側のヘルパー関数群が使い、
    /// decode 経路では `decode_commit` が内部でこの構造体を組み立てる。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        seq: SubscribeReposCursor,
        repo: Did,
        commit: Cid,
        rev: Tid,
        since: Option<Tid>,
        blocks: Vec<u8>,
        ops: Vec<RepoOpMetadata>,
        time: Option<String>,
        too_big: bool,
        rebase: bool,
    ) -> Self {
        Self {
            seq,
            repo,
            commit,
            rev,
            since,
            blocks,
            ops,
            time,
            too_big,
            rebase,
        }
    }

    pub fn seq(&self) -> SubscribeReposCursor {
        self.seq
    }

    pub fn repo(&self) -> &Did {
        &self.repo
    }

    pub fn commit(&self) -> &Cid {
        &self.commit
    }

    pub fn rev(&self) -> &Tid {
        &self.rev
    }

    pub fn since(&self) -> Option<&Tid> {
        self.since.as_ref()
    }

    pub fn blocks(&self) -> &[u8] {
        &self.blocks
    }

    pub fn ops(&self) -> &[RepoOpMetadata] {
        &self.ops
    }

    pub fn time(&self) -> Option<&str> {
        self.time.as_deref()
    }

    pub fn too_big(&self) -> bool {
        self.too_big
    }

    pub fn rebase(&self) -> bool {
        self.rebase
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoEvent {
    name: String,
    message: Option<String>,
}

impl InfoEvent {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSnapshotEvent {
    seq: SubscribeReposCursor,
    did: Did,
    blocks: Vec<u8>,
    rev: String,
    time: Datetime,
}

impl SyncSnapshotEvent {
    pub fn new(
        seq: SubscribeReposCursor,
        did: Did,
        blocks: Vec<u8>,
        rev: String,
        time: Datetime,
    ) -> Self {
        Self {
            seq,
            did,
            blocks,
            rev,
            time,
        }
    }

    pub fn seq(&self) -> SubscribeReposCursor {
        self.seq
    }

    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn blocks(&self) -> &[u8] {
        &self.blocks
    }

    pub fn rev(&self) -> &str {
        &self.rev
    }

    pub fn time(&self) -> &Datetime {
        &self.time
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityEvent {
    seq: SubscribeReposCursor,
    did: Did,
    time: Datetime,
    handle: Option<Handle>,
}

impl IdentityEvent {
    pub fn seq(&self) -> SubscribeReposCursor {
        self.seq
    }

    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn time(&self) -> &Datetime {
        &self.time
    }

    pub fn handle(&self) -> Option<&Handle> {
        self.handle.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountEvent {
    seq: SubscribeReposCursor,
    did: Did,
    time: Datetime,
    active: bool,
    status: Option<String>,
}

impl AccountEvent {
    pub fn seq(&self) -> SubscribeReposCursor {
        self.seq
    }

    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn time(&self) -> &Datetime {
        &self.time
    }

    pub fn active(&self) -> bool {
        self.active
    }

    pub fn status(&self) -> Option<&str> {
        self.status.as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    Commit(CommitEvent),
    Sync(SyncSnapshotEvent),
    Identity(IdentityEvent),
    Account(AccountEvent),
    Info(InfoEvent),
}

impl SyncEvent {
    pub fn decode(frame: RawFrame) -> Result<Self, SyncError> {
        match frame.kind {
            RawFrameKind::Message(SubscribeReposKind::Commit) => {
                Ok(Self::Commit(decode_commit(&frame.payload)?))
            }
            RawFrameKind::Message(SubscribeReposKind::Sync) => {
                Ok(Self::Sync(decode_sync(&frame.payload)?))
            }
            RawFrameKind::Message(SubscribeReposKind::Identity) => {
                Ok(Self::Identity(decode_identity(&frame.payload)?))
            }
            RawFrameKind::Message(SubscribeReposKind::Account) => {
                Ok(Self::Account(decode_account(&frame.payload)?))
            }
            RawFrameKind::Message(SubscribeReposKind::Info) => decode_info(&frame.payload),
            RawFrameKind::Error => Err(decode_error_frame(&frame.payload)),
        }
    }

    pub fn cursor(&self) -> Option<SubscribeReposCursor> {
        match self {
            SyncEvent::Commit(commit) => Some(commit.seq()),
            SyncEvent::Sync(sync) => Some(sync.seq()),
            SyncEvent::Identity(identity) => Some(identity.seq()),
            SyncEvent::Account(account) => Some(account.seq()),
            SyncEvent::Info(_) => None,
        }
    }
}

fn parse_frame_kind(header: &CborValue) -> Result<RawFrameKind, SyncError> {
    let op = header
        .get("op")
        .ok_or(SyncError::InvalidHeader("missing op field"))?;

    match op {
        CborValue::Unsigned(1) => {
            let kind = header
                .required_text("t")
                .map_err(|cause| SyncError::HeaderAccess {
                    condition: "missing or invalid t field",
                    cause,
                })?;
            Ok(RawFrameKind::Message(parse_message_kind(kind)?))
        }
        CborValue::Negative(-1) => Ok(RawFrameKind::Error),
        _ => Err(SyncError::InvalidHeader("unsupported op field")),
    }
}

fn decode_error_frame(payload: &[u8]) -> SyncError {
    let value = match decode_payload(payload) {
        Ok(value) => value,
        Err(_) => {
            return SyncError::Protocol {
                name: "UnknownError".into(),
                message: None,
            }
        }
    };
    let name = value
        .required_text("error")
        .map(|s| s.to_owned())
        .unwrap_or_else(|_| "UnknownError".into());
    let message = value.required_text("message").ok().map(|s| s.to_owned());
    SyncError::Protocol { name, message }
}

fn parse_message_kind(kind: &str) -> Result<SubscribeReposKind, SyncError> {
    match kind {
        "#commit" => Ok(SubscribeReposKind::Commit),
        "#sync" => Ok(SubscribeReposKind::Sync),
        "#identity" => Ok(SubscribeReposKind::Identity),
        "#account" => Ok(SubscribeReposKind::Account),
        "#info" => Ok(SubscribeReposKind::Info),
        _ => Err(SyncError::InvalidHeader("unsupported t field")),
    }
}

fn decode_commit(payload: &[u8]) -> Result<CommitEvent, SyncError> {
    let value = decode_payload(payload)?;
    let seq = value
        .required_unsigned("seq")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid seq",
            cause,
        })?;
    let repo = decode_did(&value, "repo", "invalid repo did")?;
    let commit = decode_cid_field(&value, "commit", "invalid commit cid")?;
    let rev = decode_tid(&value, "rev", "invalid rev")?;
    let since = decode_optional_tid(&value, "since", "invalid since")?;
    let blocks = value
        .required_bytes("blocks")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid blocks",
            cause,
        })?
        .to_vec();
    let ops = decode_ops(&value)?;
    let time = decode_optional_text(&value, "time", "invalid time")?;
    let too_big = decode_optional_bool(&value, "tooBig", "invalid tooBig")?;
    let rebase = decode_optional_bool(&value, "rebase", "invalid rebase")?;

    Ok(CommitEvent {
        seq: SubscribeReposCursor::new(seq),
        repo,
        commit,
        rev,
        since,
        blocks,
        ops,
        time,
        too_big,
        rebase,
    })
}

fn decode_info(payload: &[u8]) -> Result<SyncEvent, SyncError> {
    let value = decode_payload(payload)?;
    let name = value
        .required_text("name")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid name",
            cause,
        })?
        .to_string();
    let message = decode_optional_text(&value, "message", "invalid message")?;

    if name == "OutdatedCursor" {
        return Err(SyncError::Protocol { name, message });
    }

    Ok(SyncEvent::Info(InfoEvent { name, message }))
}

fn decode_sync(payload: &[u8]) -> Result<SyncSnapshotEvent, SyncError> {
    let value = decode_payload(payload)?;
    let seq = value
        .required_unsigned("seq")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid seq",
            cause,
        })?;
    let did = decode_did(&value, "did", "invalid did")?;
    let blocks = value
        .required_bytes("blocks")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid blocks",
            cause,
        })?
        .to_vec();
    let rev = value
        .required_text("rev")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid rev",
            cause,
        })?
        .to_string();
    let time = decode_datetime(&value, "time", "invalid time")?;

    Ok(SyncSnapshotEvent {
        seq: SubscribeReposCursor::new(seq),
        did,
        blocks,
        rev,
        time,
    })
}

fn decode_identity(payload: &[u8]) -> Result<IdentityEvent, SyncError> {
    let value = decode_payload(payload)?;
    let seq = value
        .required_unsigned("seq")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid seq",
            cause,
        })?;
    let did = decode_did(&value, "did", "invalid did")?;
    let time = decode_datetime(&value, "time", "invalid time")?;
    let handle = decode_optional_handle(&value, "handle", "invalid handle")?;

    Ok(IdentityEvent {
        seq: SubscribeReposCursor::new(seq),
        did,
        time,
        handle,
    })
}

fn decode_account(payload: &[u8]) -> Result<AccountEvent, SyncError> {
    let value = decode_payload(payload)?;
    let seq = value
        .required_unsigned("seq")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid seq",
            cause,
        })?;
    let did = decode_did(&value, "did", "invalid did")?;
    let time = decode_datetime(&value, "time", "invalid time")?;
    let active = value
        .required_bool("active")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid active",
            cause,
        })?;
    let status = decode_optional_text(&value, "status", "invalid status")?;

    Ok(AccountEvent {
        seq: SubscribeReposCursor::new(seq),
        did,
        time,
        active,
        status,
    })
}

fn decode_payload(payload: &[u8]) -> Result<CborValue, SyncError> {
    neco_cbor::decode_dag(payload).map_err(SyncError::CborDecode)
}

fn decode_did(value: &CborValue, key: &str, error: &'static str) -> Result<Did, SyncError> {
    let text = value
        .required_text(key)
        .map_err(|cause| SyncError::DecodeAccess {
            condition: error,
            cause,
        })?;
    Did::new(text).map_err(|cause| SyncError::DecodeDid {
        condition: error,
        cause,
    })
}

fn decode_tid(value: &CborValue, key: &str, error: &'static str) -> Result<Tid, SyncError> {
    let text = value
        .required_text(key)
        .map_err(|cause| SyncError::DecodeAccess {
            condition: error,
            cause,
        })?;
    Tid::new(text).map_err(|cause| SyncError::DecodeTid {
        condition: error,
        cause,
    })
}

fn decode_optional_tid(
    value: &CborValue,
    key: &str,
    error: &'static str,
) -> Result<Option<Tid>, SyncError> {
    match value.get(key) {
        None | Some(CborValue::Null) => Ok(None),
        Some(CborValue::Text(text)) => {
            Tid::new(text)
                .map(Some)
                .map_err(|cause| SyncError::DecodeTid {
                    condition: error,
                    cause,
                })
        }
        Some(_) => Err(SyncError::Decode(error)),
    }
}

fn decode_datetime(
    value: &CborValue,
    key: &str,
    error: &'static str,
) -> Result<Datetime, SyncError> {
    let text = value
        .required_text(key)
        .map_err(|cause| SyncError::DecodeAccess {
            condition: error,
            cause,
        })?;
    Datetime::new(text).map_err(|cause| SyncError::DecodeDatetime {
        condition: error,
        cause,
    })
}

fn decode_optional_handle(
    value: &CborValue,
    key: &str,
    error: &'static str,
) -> Result<Option<Handle>, SyncError> {
    match value.get(key) {
        None | Some(CborValue::Null) => Ok(None),
        Some(CborValue::Text(text)) => {
            Handle::new(text)
                .map(Some)
                .map_err(|cause| SyncError::DecodeHandle {
                    condition: error,
                    cause,
                })
        }
        Some(_) => Err(SyncError::Decode(error)),
    }
}

fn decode_optional_text(
    value: &CborValue,
    key: &str,
    error: &'static str,
) -> Result<Option<String>, SyncError> {
    match value.get(key) {
        None | Some(CborValue::Null) => Ok(None),
        Some(CborValue::Text(text)) => Ok(Some(text.clone())),
        Some(_) => Err(SyncError::Decode(error)),
    }
}

fn decode_optional_bool(
    value: &CborValue,
    key: &str,
    error: &'static str,
) -> Result<bool, SyncError> {
    match value.get(key) {
        None => Ok(false),
        Some(CborValue::Bool(flag)) => Ok(*flag),
        Some(_) => Err(SyncError::Decode(error)),
    }
}

fn decode_ops(value: &CborValue) -> Result<Vec<RepoOpMetadata>, SyncError> {
    let array = value
        .required_array("ops")
        .map_err(|cause| SyncError::DecodeAccess {
            condition: "missing or invalid ops",
            cause,
        })?;
    let mut ops = Vec::with_capacity(array.len());

    for item in array {
        let action = item
            .required_text("action")
            .map_err(|cause| SyncError::DecodeAccess {
                condition: "invalid op action",
                cause,
            })?
            .to_string();
        let path = item
            .required_text("path")
            .map_err(|cause| SyncError::DecodeAccess {
                condition: "invalid op path",
                cause,
            })?
            .to_string();
        let cid = decode_optional_cid(item, "cid", "invalid op cid")?;
        let prev = decode_optional_cid(item, "prev", "invalid prev cid")?;

        ops.push(RepoOpMetadata {
            action,
            path,
            cid,
            prev,
        });
    }

    Ok(ops)
}

fn decode_cid_field(value: &CborValue, key: &str, error: &'static str) -> Result<Cid, SyncError> {
    let value = value.get(key).ok_or(SyncError::Decode(error))?;
    decode_cid_value(value, error)
}

fn decode_optional_cid(
    value: &CborValue,
    key: &str,
    error: &'static str,
) -> Result<Option<Cid>, SyncError> {
    match value.get(key) {
        None | Some(CborValue::Null) => Ok(None),
        Some(value) => decode_cid_value(value, error).map(Some),
    }
}

fn decode_cid_value(value: &CborValue, error: &'static str) -> Result<Cid, SyncError> {
    let (tag, payload) = value.as_tag().ok_or(SyncError::Decode(error))?;
    if tag != 42 {
        return Err(SyncError::Decode(error));
    }

    let bytes = payload.as_bytes().ok_or(SyncError::Decode(error))?;
    let (prefix, cid_bytes) = bytes.split_first().ok_or(SyncError::Decode(error))?;
    if *prefix != 0x00 {
        return Err(SyncError::Decode(error));
    }

    Cid::new(base32_multibase(cid_bytes)).map_err(|cause| SyncError::DecodeCid {
        condition: error,
        cause,
    })
}

fn base32_char(index: u16) -> char {
    match index & 0x1f {
        0 => 'a',
        1 => 'b',
        2 => 'c',
        3 => 'd',
        4 => 'e',
        5 => 'f',
        6 => 'g',
        7 => 'h',
        8 => 'i',
        9 => 'j',
        10 => 'k',
        11 => 'l',
        12 => 'm',
        13 => 'n',
        14 => 'o',
        15 => 'p',
        16 => 'q',
        17 => 'r',
        18 => 's',
        19 => 't',
        20 => 'u',
        21 => 'v',
        22 => 'w',
        23 => 'x',
        24 => 'y',
        25 => 'z',
        26 => '2',
        27 => '3',
        28 => '4',
        29 => '5',
        30 => '6',
        _ => '7',
    }
}

fn base32_multibase(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(1 + (bytes.len() * 8).div_ceil(5));
    encoded.push('b');

    if bytes.is_empty() {
        return encoded;
    }

    let mut buffer = 0u16;
    let mut bits = 0u8;

    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            encoded.push(base32_char(buffer >> bits));
        }
    }

    if bits > 0 {
        encoded.push(base32_char(buffer << (5 - bits)));
    }

    encoded
}
