//! AT Protocol record value の入出力 API。
//! repo・collection・rkey で逆引きする record value の保管を提供する。

use crate::error::DatumError;

/// レコード値の保存、取得、削除を提供するトレイト。
pub trait RecordStore {
    /// 座標指定で record value を保存する。既存 record は上書きする。
    fn put_record(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        value: &[u8],
    ) -> Result<(), DatumError>;

    /// 座標指定で record value を取得する。無ければ `Ok(None)`。
    fn get_record(
        &self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<Vec<u8>>, DatumError>;

    /// 座標指定で record value を削除する。無ければ no-op。
    fn delete_record(&mut self, repo: &str, collection: &str, rkey: &str)
        -> Result<(), DatumError>;
}
