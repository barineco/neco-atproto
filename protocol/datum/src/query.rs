/// index クエリのパラメータ。
pub struct IndexQuery {
    pub repo: String,
    pub index_name: String,
    pub prefix: Option<Vec<u8>>,
    pub cursor: Option<Vec<u8>>,
    pub limit: usize,
    pub reverse: bool,
}

/// index クエリの結果エントリ。
pub struct IndexEntry {
    pub rkey: String,
    pub index_key: Vec<u8>,
}
