# neco-atproto-xrpc

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol の XRPC クエリおよびプロシージャ要求を型付きで組み立て、通信実行境界を通して応答とエラーを復号するライブラリです。対応環境は Rust 1.88 以降で、サーバー側の共通認証・エラー型とアプリパスワード型も備えています。

## 導入

```toml
[dependencies]
neco-atproto-xrpc = "0.2"
```

## 使用例

```rust
use neco_atproto_core::Nsid;
use neco_atproto_xrpc::{
    build_wire, execute_xrpc, OperationExecutor, QueryValue, XrpcBody, XrpcFailure, XrpcMethod,
    XrpcRequest,
};

let request = XrpcRequest::new(
    Nsid::new("com.atproto.identity.resolveHandle")?,
    XrpcMethod::Query,
    vec![("handle".into(), QueryValue::String("bsky.app".into()))],
    XrpcBody::Absent,
    vec![],
)?;
let wire = build_wire("https://bsky.social", &request)?;
assert_eq!(wire.method, "GET");

fn call_json(
    executor: &mut dyn OperationExecutor,
    request: &XrpcRequest,
) -> Result<serde_json::Value, XrpcFailure> {
    execute_xrpc(executor, request)?.decode_json()
}
```

## 主な API

| 項目 | 役割 |
|---|---|
| `XrpcRequest`, `XrpcBody` | 操作識別子・クエリ配列・メディア型付き本文・ヘッダーを検証した要求 |
| `XrpcOrigin` | オリジン専用の URL 検証と借用アクセス |
| `build_wire` | 要求から下位通信層向けの HTTP 指示へ変換 |
| `OperationExecutor`, `HttpHostAdapter` | ネットワーク実行境界トレイトと標準実装 |
| `execute_xrpc`, `XrpcResponse` | 実行から 2xx 応答の JSON・空本文・バイナリ復号までを一貫処理 |
| `XrpcFailure`, `XrpcFailureKind` | 入力・符号化・復号・リモート XRPC エラー・HTTP・通信失敗の分類 |
| `auth::AppPassword` | 検証済みアプリパスワード値 ( `expose()` で明示参照 ) |
| `server::XrpcErrorResponse`, `server::AuthInfo` | サーバー実装と共有するエラー応答と認証情報 |

## 設計上の性質

通信境界では次の性質を保証します。

- 機密情報の保護: 要求・応答・失敗のデバッグ出力はヘッダー名と本文長のみを表示し、生の値は明示的なアクセサから取得
- 認証と再試行の分離: 認証ヘッダーの付与、OAuth 2.0 連携、および再試行制御は上位の利用側 ( `neco_atproto::oauth` など ) が所有
- 厳密なメディア型検査: `Content-Type` は本文型が所有し、MIME 文法と応答の重複ヘッダーを検証

## 検証

```sh
cargo test -p neco-atproto-xrpc
```

## ライセンス

[MIT License](LICENSE)
