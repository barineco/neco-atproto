# neco-atproto-repo

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol v3 リポジトリのブロックストア、MST、コミットの署名と検証、二段階バッチ更新、および CAR アーカイブと包含証明を実装したライブラリです。対応環境は Rust 1.82 以降です。

## 導入

```toml
[dependencies]
neco-atproto-repo = "0.2"
```

## 使用例

```rust
use neco_atproto_core::{Cid, Did, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::{
    export_repo, import_repo, verify_commit_signature, CommitManager, CommitSigner,
    RecordLocator, RepoWrite, SigningKey,
};

fn commit_and_roundtrip(
    signer: &dyn CommitSigner,
    signing_key: &SigningKey,
    record_cid: Cid,
    record_bytes: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    let did = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur")?;
    let mut store = MemoryBlockStore::new();
    store.write_block(record_cid.clone(), record_bytes)?;

    let mut manager = CommitManager::new(store, did.as_str(), None);
    let locator = RecordLocator::new(
        did,
        Nsid::new("app.bsky.feed.post")?,
        RecordKey::new("3jqfcqzm3fo2j")?,
    );
    let rev = Tid::next(None, 1_700_000_000_000_000, 0)?;
    let candidate =
        manager.apply(vec![RepoWrite::create(locator, record_cid, None)], signer, &rev)?;
    let outcome = manager.publish(candidate, None)?;

    let car = export_repo(manager.store(), outcome.sealed().cid())?;
    let (_imported_store, commit, _root_cid) = import_repo(&car)?;
    verify_commit_signature(&commit, signing_key)?;
    Ok(())
}
```

## 主な API

| 項目 | 役割 |
|---|---|
| `blockstore::BlockStore` | 読み書き時に CID を照合するブロックストア抽象 ( メモリ・ファイル・候補実装を同梱 ) |
| `mst::MstWalker`, `MstWriter` | MST の走査と書き込み |
| `diff_mst`, `verify_mst_integrity` | MST の差分抽出と上限付き整合性検証 |
| `get_covering_proof` | 単一レコードの存在・不在証明に必要なノード集合の抽出 |
| `CommitData`, `CommitSigner` | コミット v3 の決定論的符号化と K256・P256 署名・検証 |
| `CommitManager`, `RepoWrite` | 候補ストア上での二段階 CAS 更新と公開後フック通知 |
| `export_repo`, `import_repo` | CAR v1 アーカイブの完全出力・取り込み ( 差分 CAR 生成と逆適用照合も提供 ) |
| `build_record_proof_car`, `verify_record_proof_car` | レコードの存在・不在証明アーカイブの生成と検証 |
| `RecordLocator`, `admit_record` | 解決済み DID ベースのレコード位置と 1 MiB 以下のレコード受理検査 |

## 整合性保証と既定の上限

リポジトリ更新と取り込みでは次の検証規則と上限を適用しています。

- 二段階更新: メソッド `CommitManager::apply` は候補ストア上で TID の単調増加・CAS 条件・先頭一致を検証し、公開時に到達閉包を再確認してフックを実行
- レコード受理: `admit_record` は 1 MiB 以下、CIDv1 `dag-cbor`、非空の型名、符号付き 64 ビット整数範囲、および正当なリンクのみを受理
- 上限付き検証: 既定の上限はアーカイブ 256 MiB・1,000,000 ブロック・1 ブロック 1 MiB・最大深さ 128 であり、到達不能ブロックは取り込みから除外

## 検証

```sh
cargo test -p neco-atproto-repo
```

## ライセンス

[MIT License](LICENSE)
