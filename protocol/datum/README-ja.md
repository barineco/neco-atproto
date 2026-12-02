# neco-atproto-datum

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

リポジトリのレコードに対する二次索引と原子的コミット射影フック、および誤り訂正パリティサイドカーとブロックストア自動修復を提供するライブラリです。対応環境は Rust 1.82 以降です。

## 導入

```toml
[dependencies]
neco-atproto-datum = "0.1"
```

## 使用例

```rust
use neco_atproto_datum::mst_store::make_cursor;
use neco_atproto_datum::{
    encode_car_parity, recover_car, IndexQuery, IndexStore, MstIndexStore, ParityConfig,
};

let mut store = MstIndexStore::new();
store.insert("did:plc:alice", "by-author", b"alice", "rk1")?;
store.insert("did:plc:alice", "by-author", b"alice", "rk2")?;

let page1 = store.query(&IndexQuery {
    repo: "did:plc:alice".to_owned(),
    index_name: "by-author".to_owned(),
    prefix: Some(b"alice".to_vec()),
    cursor: None,
    limit: 1,
    reverse: false,
})?;
let page2 = store.query(&IndexQuery {
    repo: "did:plc:alice".to_owned(),
    index_name: "by-author".to_owned(),
    prefix: Some(b"alice".to_vec()),
    cursor: Some(make_cursor(&page1[0].index_key, &page1[0].rkey)),
    limit: 1,
    reverse: false,
})?;
assert_eq!(page2.len(), 1);

let config = ParityConfig::new(16, 4)?;
let parity = encode_car_parity(car_bytes, &config)?;
let repaired = recover_car(damaged_car_bytes, &parity)?;
```

## 主な API

| 項目 | 役割 |
|---|---|
| `IndexStore`, `MstIndexStore` | 前方一致・カーソル・逆順クエリと鮮度判定を備えた二次索引ストア |
| `SharedIndexStore`, `IndexSchema` | スレッド共有ラッパーとバージョン付き索引スキーマ定義 |
| `DatumCommitHook`, `IndexedRevision` | コミット時に原子的射影と再構築を行うフック実装 |
| `ParityConfig`, `ParityCommitHook` | Reed-Solomon パリティの構成とコミット時更新フック |
| `RecoveringBlockStore`, `RepairOutcome` | 破損・欠落ブロックを復元し CID 検証後に書き戻すブロックストア |
| `encode_car_parity`, `recover_car` | CAR アーカイブ向けパリティサイドカー ( RSPC v1 ) の生成と復元 |

## 原子的射影とパリティ修復の上限

索引更新と誤り訂正修復では次の保証と上限を適用しています。

- 原子的射影: 候補スナップショット上でコミット連続性・TID 単調増加・MST 整合性・差分逆適用を検証し、基準リビジョンが一致した場合のみ本ストアへ一括適用 ( 同一リビジョンの再適用は冪等、失敗時は元の状態を維持 )
- パリティ構成: 既定はデータ 16・パリティ 4 ( 合計最大 255 シャード、1 ブロック最大 65,535 バイト ) で、グループあたりパリティ数までの欠損・破損を CID 照合付きで復元
- サイドカー上限: サイドカー最大 64 MiB・65,536 グループ、対象アーカイブ最大 256 MiB・1,000,000 ブロック

## 検証

```sh
cargo test -p neco-atproto-datum
```

## ライセンス

[MIT License](LICENSE)
