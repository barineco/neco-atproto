# neco-atproto-docker-pds

[English](README.md) | [プロジェクトの概要](../../../README-ja.md)

環境変数から設定を読み取り、ファイル永続化と firehose を有効にした PDS をコンテナ上で起動する実行バイナリです。パッケージ定義 `Cargo.toml` で `publish = false` を指定しており、リポジトリからビルドして利用します。

## 起動方法

必須の環境変数を設定し、ディレクトリ `services/pds/docker` からコンテナを起動します。

```sh
cd services/pds/docker
docker compose up -d
```

起動後は `describeServer` エンドポイントで応答を確認できます。

```sh
curl http://localhost:2583/xrpc/com.atproto.server.describeServer
```

## 環境変数

### 必須項目

| 変数名 | 内容 |
|---|---|
| `PDS_DATA_DIR` | 永続状態・ブロックストア・リポジトリ鍵の保存先ディレクトリ ( Compose 既定は `/data/pds` ) |
| `PDS_SERVER_DID` | サーバー自身の識別子 ( 例: `did:web:pds.example.com` ) |
| `PDS_JWT_SECRET` | トークン署名用の 32 バイト秘密鍵 ( 16 進 64 文字、openssl 等で生成 ) |
| `PDS_PLC_SIGNING_KEY` | PLC ローテーション署名用の 32 バイト秘密鍵 ( 16 進 64 文字 ) |
| `PDS_IDENTITY_RESOLVER_ENDPOINT` | ハンドル解決に使う XRPC オリジン |
| `PDS_PLC_DIRECTORY_ENDPOINT` | PLC 操作送信および監査ログ取得に使うディレクトリオリジン |

### 任意項目

| 変数名 | 既定値 | 内容 |
|---|---|---|
| `PDS_PORT` | 2583 | 全インターフェース ( 0.0.0.0 ) で待ち受けるポート番号 |
| `PDS_ENDPOINT` | `http://localhost:2583` | 外部へ公開するエンドポイント URL |
| `PDS_DID_PLC_URL` | `https://plc.directory` | DID 文書の解決に使うディレクトリ URL |
| `PDS_AVAILABLE_USER_DOMAINS` | 空 | ハンドルに許可するドメイン接尾辞 ( カンマ区切り ) |
| `PDS_CONTACT_EMAIL` | 未設定 | サーバー情報応答の連絡先へ表示するメールアドレス |

## データの永続化

データディレクトリ `PDS_DATA_DIR` 配下には次の領域が保存されます。同梱の Compose 設定は名前付きボリューム `pds-data` をコンテナ内の `/data/pds` へマウントしているため、再起動後もデータを保持できます。

- 永続状態ファイル: `pds-state.json`
- ブロックストア: `repository-blocks/`
- リポジトリ署名鍵: `repository-keys/`

## ライセンス

[MIT License](../../../LICENSE)
