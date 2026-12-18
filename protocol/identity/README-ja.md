# neco-atproto-identity

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

AT Protocol のハンドルと DID の双方向解決、公開鍵の相互変換、および PLC 操作の構築・署名・監査ログ検証・ディレクトリ送信を提供するライブラリです。対応環境は Rust 1.88 以降です。

## 導入

```toml
[dependencies]
neco-atproto-identity = "0.3"
```

## 使用例

差し替え可能なトランスポート ( 本番通信用の標準実装またはテスト用フィクスチャ ) を `ResolvingIdentity` へ渡して識別子を解決します。

```rust
use neco_atproto_core::AtIdentifier;
use neco_atproto_identity::{
    IdentityFailure, IdentityInfo, IdentityResolver, IdentityTransport,
    ResolutionEnvironment, ResolvingIdentity,
};

fn resolve<T: IdentityTransport>(
    transport: T,
    identifier: &AtIdentifier,
) -> Result<IdentityInfo, IdentityFailure> {
    let mut resolver = ResolvingIdentity::new(transport, ResolutionEnvironment::Public);
    resolver.resolve_identity(identifier)
}
```

## 主な API

| モジュール / 型 | 役割 |
|---|---|
| `IdentityTransport`, `IdentityResolver` | トランスポート抽象と解決インターフェース |
| `ResolvingIdentity` | 双方向ハンドル検証を備えた標準リゾルバー |
| `StandardIdentityTransport` | HTTP・XRPC による本番向けトランスポート実装 |
| `fixture::FixtureIdentityTransport` | オフライン試験向けの決定論的フィクスチャ実装 |
| `ResolutionEnvironment` | 公開環境と、`.test` やローカルホストを許可する開発環境の切替 |
| `DidDocument`, `HandleStatus` | 任意精度 JSON を保持する検証済み DID 文書とハンドル照合状態 |
| `did_key::ParsedDidKey` | 曲線点検証付き secp256k1・P-256 圧縮公開鍵の相互変換と `verify_prehash` 署名検証 |
| `plc::PlcOperationBuilder` | PLC 操作の構築と署名検証 |
| `plc::AuditLog` | 72 時間回復規則を含む監査ログ検証 |
| `plc_directory::HttpPlcDirectoryTransport` | PLC ディレクトリへの操作送信と受領結果の生成 |

## 主な仕様と制約

識別子解決と PLC 検証では次の仕様と上限を適用しています。

- 対応メソッド: アカウント解決は PLC 方式 ( 24 文字 ) とホスト名のみの Web 方式に対応
- 公開鍵形式: 曲線点検証付きの `did:key` 解析・符号化を提供
- 双方向確認: ハンドル入力時は DID 文書の先頭主張から逆引き照合まで一致した場合のみ成功とし、DID 入力時は文書と検証状態を分離して返却
- PLC 検証: 1 から 5 個の一意なローテーション鍵、署名済み DAG-CBOR 最大 7,500 バイト、raw64・low-S 署名、および上位鍵優先の 72 時間分岐回復ウィンドウを検査
- 通信本文の上限: 定数 `IDENTITY_HTTP_BODY_LIMITS` は要求本文 4,096 バイト・応答本文 8,192 バイトを上限として適用

## 検証

```sh
cargo test -p neco-atproto-identity
```

## ライセンス

[MIT License](LICENSE)
