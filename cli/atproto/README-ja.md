# neco-atproto-cli

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

端末から AT Protocol と Bluesky のアカウントへログインし、プロフィール・タイムライン・スレッド・通知の閲覧、テキスト投稿、およびカタログゴールの実行を行えるコマンドラインツールです。動作環境は macOS と Linux です。

## インストール

リポジトリのルートでインストールスクリプトを実行します。現在の Git リビジョンを埋め込んだ release バイナリをビルドし、`$HOME/.local/bin/neco-atproto-cli` へ配置します。環境が macOS の場合はアドホックなコード署名を付与します。

```sh
cli/atproto/scripts/install-neco-atproto-cli
export PATH="$HOME/.local/bin:$PATH"
```

## クイックスタート

ログイン後、アカウント確認・タイムライン閲覧・テキスト投稿をそのまま実行できます。

```sh
neco-atproto-cli login bsky.app
neco-atproto-cli whoami
neco-atproto-cli timeline --limit 20
neco-atproto-cli post "Hello from neco-atproto"
```

アプリパスワードでログインする場合は、識別子 ( ハンドルまたは DID ) を指定して非表示入力からパスワードを渡します。

```sh
neco-atproto-cli login app-password account.example.com
```

## 主なコマンド

すべてのサブコマンドでヘルプオプションを受け付けます。引数なしで端末から起動すると対話モード ( REPL ) が開き、パイプなど非端末入力ではヘルプを表示します。

| コマンド | 用途 |
|---|---|
| `login HANDLE [--no-browser]` | ブラウザを用いた OAuth 2.0 + DPoP ログイン |
| `login app-password IDENTIFIER` | アプリパスワードを用いたセッション作成 |
| `whoami [--verbose\|-v]` | 現在のアカウント DID とハンドル検証状態の確認 |
| `logout [--force\|-f]` | サーバー側セッションの削除とローカルセッションの破棄 |
| `profile [ACTOR] [--json]` | 指定アカウントまたは自身のプロフィール表示 |
| `timeline [--limit N] [--cursor C] [--json]` | タイムラインの取得 ( 1 から 100 件 ) |
| `thread URI [--depth N] [--json]` | 指定 AT URI の投稿スレッド表示 ( 深さ 0 から 1000 ) |
| `notifications [--limit N] [--cursor C] [--json]` | 通知一覧の取得 ( 1 から 100 件 ) |
| `post [--yes\|-y] [--] TEXT` | テキスト投稿の作成 ( 既定で送信前に確認 ) |
| `goal [GOAL ...]` | カタログ内ゴールの一覧表示と実行 |
| `config <get\|set\|unset\|list\|path>` | 接続先と動作設定の参照・更新 |
| `repl` | 対話モードの明示的な開始 ( 終了は exit または quit ) |
| `version` / `--version` | 版とビルド時の Git リビジョン表示 |

## ログインとセッション管理

認証方式は OAuth とアプリパスワードの二通りに対応しています。取得したセッションは権限 `0600` のファイルへ原子的に保存し、閲覧・投稿・ゴール実行の途中でアクセストークンの期限切れを検出すると自動で一回だけ更新を試みます。

- OAuth ログイン: ループバックのコールバックサーバーを立てて既定ブラウザを開き、最大 300 秒待機してスコープ `atproto transition:generic` の認可を完了する。手動で URL を開く場合は `--no-browser` を指定し、表示されたコールバックポートを転送して利用する
- セッションの保存先: 既定パスは次のとおり ( OAuth の途中状態は同ディレクトリの `pending-<id>.json` )

```text
XDG_STATE_HOME 設定時: $XDG_STATE_HOME/necosystems/neco-atproto/cli/active.json
未設定時:              $HOME/.local/state/necosystems/neco-atproto/cli/active.json
```

- 詳細確認: オプション `whoami --verbose` は 2 行目に接続先と認証方式を追記する
- ログアウト: アプリパスワードの `logout` でサーバーへ到達不能な場合はローカル削除の可否を確認し、`--force` を付けると確認を省いて即座に削除する

## 閲覧・投稿・ゴール実行

プロフィール・タイムライン・スレッド・通知の各閲覧コマンドは、既定で人間が読みやすい整形テキストとページ送り用カーソルを標準出力へ出します。オプション `--json` を付けると、検証済み応答の JSON 全体を整形して出力します。

投稿コマンド `post` は既定で標準エラー出力へ本文プレビューを出して確認を求めます。確認の切り替えと先頭ハイフンの扱いは次のとおりです。

- 一回だけ確認を省く: オプション `--yes` または `-y` を指定
- 常時確認を外す: 設定で `confirm-post` を `false` へ変更
- ハイフン始まりの本文: 区切り `--` の後ろへテキストを記述

カタログ実行コマンド `goal` は、SDK のゴール・レシピカタログ ( 単一または複合の XRPC 実行計画、詳細は [docs/goals-and-foundations.md](../../docs/goals-and-foundations.md) ) を直接呼び出す機能です。引数なしで全ゴールと必要な入力ポートを一覧でき、実行時には次のオプションで入力や保存先を指定します。

```sh
neco-atproto-cli goal
neco-atproto-cli goal profile.current
neco-atproto-cli goal app.bsky.feed.getTimeline --input 'operation.params={"limit":5}'
neco-atproto-cli goal com.atproto.repo.uploadBlob --input-file operation.input=image.png --media-type operation=image/png
neco-atproto-cli goal session.current --recipe session.current.refresh
```

| オプション | 用途 |
|---|---|
| `--recipe RECIPE` | 複数レシピを持つゴールで実行手順を明示選択 |
| `--input PORT=JSON` | ポートへ渡す Lexicon JSON 値 |
| `--input-file PORT=PATH` | ファイルから入力を読み込み ( 生バイナリはバイト列、他は JSON ) |
| `--media-type SITE=TYPE` | 生バイナリ送信サイトのメディア型指定 |
| `--output-file PATH` | 出力値またはバイナリ応答の保存先ファイル |

パスワードなどシェル履歴から分離したい値は `--input-file` でファイル経由にて渡してください。

## 設定とローカル PDS への接続

設定ファイルは `$XDG_CONFIG_HOME/necosystems/neco-atproto/config.json` ( 未設定時は `$HOME/.config/necosystems/neco-atproto/config.json` ) に JSON で保存されます。

| キー | 既定値 | 用途 |
|---|---|---|
| `appview-endpoint` | `https://public.api.bsky.app` | 公開 AppView 接続先 |
| `pds-endpoint` | `https://bsky.social` | ハンドル解決とログインに使う PDS 接続先 |
| `plc-directory` | `https://plc.directory` | DID 文書を取得する PLC ディレクトリ |
| `confirm-post` | `true` | 投稿前の確認プロンプトの有効・無効 |

接続先 `pds-endpoint` にループバックアドレスを設定すると自動的に開発用モードへ切り替わり、`.test` ハンドルと HTTP 接続を許可します。ローカル開発用 PDS ( [neco-atproto-pds-cli](../pds/README-ja.md) ) は同じポート 2583 でローカル PLC 応答も兼ねるため、両方の接続先を `http://127.0.0.1:2583` に設定して利用します。

```sh
export XDG_CONFIG_HOME=/path/to/disposable/config
export XDG_STATE_HOME=/path/to/disposable/state
neco-atproto-cli config set pds-endpoint http://127.0.0.1:2583
neco-atproto-cli config set plc-directory http://127.0.0.1:2583
neco-atproto-cli login app-password alice.test
```

## 終了コード

結果は標準出力へ、エラーは標準エラー出力へ出力します。コマンド引数や構文の誤りは終了コード 2、認証・通信・設定などの実行失敗は終了コード 1 を返します。

## ライセンス

[MIT License](../../LICENSE)
