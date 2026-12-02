//! Minimal helpers for `com.atproto.sync.subscribeRepos`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscribeReposCursor(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeReposKind {
    Commit,
    Sync,
    Identity,
    Account,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscribeReposEnvelope {
    kind: SubscribeReposKind,
    seq: Option<SubscribeReposCursor>,
}

impl SubscribeReposCursor {
    pub const LEXICON_ID: &'static str = "com.atproto.sync.subscribeRepos";

    pub fn new(value: u64) -> Self {
        Self(value)
    }

    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl SubscribeReposEnvelope {
    pub const LEXICON_ID: &'static str = "com.atproto.sync.subscribeRepos";

    pub fn new(kind: SubscribeReposKind, seq: Option<SubscribeReposCursor>) -> Self {
        Self { kind, seq }
    }

    pub fn kind(self) -> SubscribeReposKind {
        self.kind
    }

    pub fn seq(self) -> Option<SubscribeReposCursor> {
        self.seq
    }
}
