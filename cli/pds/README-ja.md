# neco-atproto-pds-cli

[English](README.md) | [プロジェクトの概要](../../README-ja.md)

開発用のローカル PDS を起動し、アカウント作成や稼働状態の確認を行えるコマンドラインツールです。ローカル専用の PLC ディレクトリ応答を内蔵しており、外部サーバーなしでアカウント作成からログイン・投稿・再起動後の復元まで検証できます。動作環境は macOS と Linux です。

## インストール

リポジトリのルートでインストールスクリプトを実行します。既定では release バイナリを `$HOME/.local/bin` へ配置し、開発オプション `--dev` を付けると debug バイナリを配置します。環境が macOS の場合はアドホックなコード署名を付与します。

```sh
cli/pds/scripts/install-neco-atproto-pds-cli
export PATH="$HOME/.local/bin:$PATH"
```

末尾の省略可能引数に任意のディレクトリを渡すと配置先を変更できます。

```text
install-neco-atproto-pds-cli [--dev] [DESTINATION]
```

## クイックスタート

ローカルのポート 2583 で PDS を起動し、別端末から開発用アカウントを作成します。パスワードは端末の非表示入力で渡します。

```sh
# 端末 1: ファイル永続化モードで起動 ( Ctrl-C で停止 )
neco-atproto-pds-cli serve

# 端末 2: ローカル開発用アカウントの作成 ( .test ドメインを使用 )
neco-atproto-pds-cli create-account --handle alice.test --host http://127.0.0.1:2583
```

サーバーが応答しているかは `describeServer` エンドポイントで確認できます。

```sh
curl http://127.0.0.1:2583/xrpc/com.atproto.server.describeServer
```

## コマンドと対話モード

直接実行と対話モード ( REPL ) の両方に対応しています。引数なしで端末から起動すると対話モードに入り、非端末入力ではヘルプを表示します。

| コマンド | 直接実行 | 対話モード | 用途 |
|---|---|---|---|
| `serve [オプション]` | 対応 | 対応 | ローカル PDS を起動 ( ポート・保存先・メモリ・詳細出力を指定可、既定 2583 ) |
| `create-account --handle HANDLE [--host URL]` | 対応 | 対応 | 非表示パスワード入力でアカウントを作成し識別子とハンドルの JSON を出力 |
| `status [--verbose\|-v]` | 非対応 | 対応 | 管理中 PDS の稼働状態を表示 ( 詳細指定で応答確認とスレッド状態を追加 ) |
| `stop` | 非対応 | 対応 | 対話モード内で起動した PDS を停止 |
| `repl` | 対応 | 非対応 | 対話モードを明示的に開始 |
| `completions fish` | 対応 | 非対応 | Fish シェル用の補完定義を出力 |
| `version` / `--version` | 対応 | 対応 | 版、Git リビジョン、およびビルドプロファイルを表示 |
| `help` / `--help` | 対応 | 対応 | 利用可能なコマンド一覧を表示 |
| `exit` / `quit` | 非対応 | 対応 | 稼働中 PDS を停止して対話モードを終了 |

対話モードでは、起動した PDS をバックグラウンドで動かしたまま状態確認・アカウント作成・停止を続けて実行できます。起動時や確認時に `--verbose` オプションを付けると、ストレージ種別・永続化の有無・応答確認結果などの読み取り専用診断を追加表示します。

## ストレージモード

保存方式は三つから選択でき、`--memory` と `--data-dir` は排他です。

| モード | 指定方法 | 保存先と寿命 |
|---|---|---|
| 既定ファイル保存 | 指定なし | `$XDG_STATE_HOME/necosystems/neco-atproto/pds` へ永続保存 ( 未設定時はホーム配下 ) |
| 任意ディレクトリ保存 | `--data-dir PATH` | 指定パスへ永続保存 |
| メモリ保存 | `--memory` | メモリ上のみに保持し、停止時に破棄 |

ファイル保存モードでは、JWT 秘密鍵、PLC 署名鍵、ローカル PLC ディレクトリ記録、リポジトリ鍵、ブロックストア、および PDS 状態をすべてディレクトリ内へ保存します。アカウント作成直後から署名付き初期コミットを持つ空リポジトリが生成され、初期の identity・account・commit・sync イベントが `subscribeRepos` と `getRepo` から取得可能です。

## メイン CLI と組み合わせたローカル検証

起動したローカルサーバーは同じポートでローカル PLC の DID 文書応答も兼ねるため、[neco-atproto-cli](../atproto/README-ja.md) の両接続先を同じアドレスへ向けて一連の操作を確認できます。

```sh
# 端末 1: 一時ディレクトリで PDS を起動
export DEV_DIR="$(mktemp -d)"
neco-atproto-pds-cli serve --port 2583 --data-dir "$DEV_DIR/pds"

# 端末 2: アカウント作成・ログイン・状態確認
export XDG_CONFIG_HOME="$DEV_DIR/config"
export XDG_STATE_HOME="$DEV_DIR/state"
neco-atproto-pds-cli create-account --handle alice.test --host http://127.0.0.1:2583
neco-atproto-cli config set pds-endpoint http://127.0.0.1:2583
neco-atproto-cli config set plc-directory http://127.0.0.1:2583
neco-atproto-cli login app-password alice.test
neco-atproto-cli whoami
```

サーバーを停止した後に同じ保存ディレクトリとポートで再起動しても、アカウント・リポジトリ・有効期限内のセッションはそのまま引き継がれます。

## ライセンス

[MIT License](../../LICENSE)
