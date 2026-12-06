# neco-atproto-core

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の基本識別子とプリミティブ値 ( DID・ハンドル・NSID・TID・レコードキー・CID・日時・言語タグ・AT 識別子・AT URI ) を検証済みの型として提供するライブラリです。対応環境は Rust 1.82 以降で、すべての型が `serde` の文字列直列化・復号に対応しています。

## 導入

```toml
[dependencies]
neco-atproto-core = "0.3"
```

## 使用例

```rust
use neco_atproto_core::{AtUri, Handle, Tid};

let handle = Handle::new("Alice.Example")?;
assert_eq!(handle.as_str(), "alice.example");

let t1 = Tid::next(None, 1_700_000_000_000_000, 7)?;
let t2 = Tid::next(Some(&t1), 1_700_000_000_000_000, 7)?;
assert!(t2.as_str() > t1.as_str());

let uri = AtUri::new(format!(
    "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/{}",
    t1.as_str()
))?;
assert_eq!(uri.collection().unwrap().as_str(), "app.bsky.feed.post");
```

## 主な型と検証規則

すべての値型は `new` による検証付き構築と `as_str` を備え、構築失敗時は入力値と不成立条件を保持する構造化エラーを返します。

| 型 | 役割と主な制約 |
|---|---|
| `Did` | 最大 2048 バイトの DID ( メソッド部は小文字、識別子部の大小文字を保持 ) |
| `Handle` | 最大 253 バイトのドメイン形式ハンドル ( 小文字へ正規化 ) |
| `Nsid` | 最大 317 バイトの名前空間識別子 ( 3 セグメント以上、ドメイン部を小文字化、末尾名は大文字・小文字を保持 ) |
| `Tid` | 13 文字のソート可能タイムスタンプ ID ( `Tid::next` で厳密単調増加を保証 ) |
| `RecordKey` | 1 から 512 バイトのレコードキー ( ドット単体・二連続ドットを拒否 ) |
| `Cid` | 小文字 base32 形式の CIDv1 ( `neco-cid` で検証 ) |
| `Datetime` | 厳密な RFC 3339 日時 ( 任意精度の小数秒を保持し時刻比較と時間窓判定を提供 ) |
| `Language` | RFC 5646 構文の言語タグ ( 構文のみ検査しレジストリ登録判定は呼び出し側で実施 ) |
| `AtIdentifier` | 検証済みの DID またはハンドルを保持する列挙型 |
| `AtUri` | スキーム `at://` の解析と正規化 ( 権限・コレクション・レコードキーを取得 ) |

## 検証

```sh
cargo test -p neco-atproto-core
```

## ライセンス

[MIT License](LICENSE)
