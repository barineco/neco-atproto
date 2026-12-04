# ゴール・レシピと基盤構成

[文書一覧](README.md) | [neco-atproto の概要](../README-ja.md)

五言語 SDK が共有するゴールとレシピの仕組み、およびその基盤である [necoherence](https://github.com/barineco/necoherence) と [neco-quotient](https://github.com/barineco/neco-quotient) との関係を示します。

## ゴールとレシピ

**ゴール**は、呼び出し元が達成したい目的を表す識別子です。単一の XRPC 操作へそのまま対応するゴールのほか、複数の操作や経路を束ねる複合ゴールがあります。

**レシピ**は、あるゴールを達成するために型付きの操作呼び出し ( サイト ) を接続した検証済みの実行計画です。同一のゴールに対して、利用者がすでにセッションを保持しているかどうかなど前提状態が異なる複数のレシピが存在する場合があります。

### 複合ゴールとレシピの例

複合ゴールでは、次のように前提条件に応じたレシピから操作を直列に接続します。

```text
profile.current
  profile.current.with-login:   createSession -> getProfile
  profile.current.with-session: getProfile (既存セッションを利用)

session.current
  session.current.acquire:      createSession
  session.current.refresh:      refreshSession

video.status
  video.upload.status:          createSession -> getServiceAuth -> uploadVideo -> getJobStatus
```

### 入力ポートと実行前検査

各レシピは、必要な入力ポート ( 呼び出し元の値・選択中セッション・動画契約 ) と実行対象のサイト一覧を記述子として持ちます。実行系は通信を始める前に入力ポートと認証条件を検査し、不足がある場合は Rust SDK では `NeedsInput` を返します。他の四言語では実行失敗 ( `GoalExecutionFailure` または `ExecutionFailure` ) として返します。

### 五言語共通のカタログ

検証済みの合成結果と型シグニチャは共有ノードで正規化した `goals_catalog.json.gz` ( スキーマ `atproto-goal-catalog@3` ) に格納され、五言語すべての SDK パッケージへ同梱されます。各言語のランタイムが同じカタログを読み込んで実行するため、同じゴールとレシピに対して言語間で一致する検証と通信手順を得られます。五言語共通の薄いクライアント ( `AtprotoClient` / `neco_atproto/client` ) からも直接呼び出せます。各言語の呼び出し口は `run_recipe` または `runRecipe` です。

## necoherence と neco-quotient との関係

型検証・コード生成・ゴール実行は、下図に示す三つの基盤階層と各言語の HTTP アダプターで構成されます。

```mermaid
graph LR
    NQ["neco-quotient<br/>商・証明書照合・正規符号化・保持判定"]
    NH["necoherence<br/>型検証・合成ソルバー・五言語生成・実行基盤"]
    NHA["necoherence-http-adapter<br/>各言語の HTTP 副作用実行"]
    NA["neco-atproto<br/>AT Protocol 実装・PDS・リレー・CLI・五言語 SDK"]

    NQ --> NH
    NH --> NHA
    NH --> NA
    NHA --> NA
```

### neco-quotient

基盤 [barineco/neco-quotient](https://github.com/barineco/neco-quotient) は Lean で検証した商・証明書・保持判定・正規符号化の層を担います。

- 設計時: 精密化証明書の検証と正規符号化の仕様を提供
- 実行時: 証明書照合、残余記録の正規符号化、およびデータ保持判定を基盤内部で実行

### necoherence

基盤 [barineco/necoherence](https://github.com/barineco/necoherence) は型検証・ゴール導出木の探索・多言語生成および実行状態機械を担います。

- 設計時: 型シグニチャ検証、ゴール導出木の探索・検証、および五言語コード生成を実行
- 実行時: カタログ受け入れ検証、値検証、および合成計画の実行状態機械を提供

### neco-atproto

本リポジトリの `neco-atproto` は AT Protocol の仕様解析からプロトコル実装・サーバー・五言語 SDK までを担います。

- 設計時: Lexicon スキーマの解析、型シグニチャ変換、ゴールカタログおよび五言語向け出力の生成を実行
- 実行時: プロトコル層・PDS・リレー・CLI と、生成済み五言語パッケージを提供

### 層間の呼び出し境界

実行時に直接呼び出す外部基盤は `necoherence` と各言語の HTTP アダプターです。最下層の `neco-quotient` は、実行時には基盤内部から消費されます。

設計時のみ、生成器クレート `neco-atproto-generator` が `neco-quotient-certificate` を直接参照して精密化結果を検証します。

## 設計時と実行時の流れ

### 設計時 ( コード生成とゴール合成 )

設計時の生成手順は次の流れで進みます。

1. クレート `neco-atproto-adapter` が upstream の Lexicon 文書を厳密な数値・キー表現のまま読み込み、型シグニチャと AT 固有の宣言へ変換
2. クレート `neco-atproto-generator` が型依存の閉包を収集し、`necoherence-composition-solver` で各ゴールの導出木を探索・検証
3. 生成ツール `necoherence-generator` が検証済みシグニチャと宣言ダイジェストから五言語の型・コーデック・アダプターおよび `goals_catalog.json.gz` を生成

### 実行時 ( 受け入れ検証と通信駆動 )

実行時は次の流れで検証と通信を行います。

1. 各言語のパッケージがカタログと型シグニチャを `necoherence` ランタイムへ渡し、宣言ダイジェストと証明書 ( 内部で `neco-quotient` を使用 ) を照合して計画を受け入れ
2. 実行状態機械がレシピを進行させ、通信が必要な地点でリクエスト指示を返却。各言語の HTTP アダプターが通信を実行し、応答や障害の観測結果を状態機械へ返して次の段階へ遷移
3. 通信試行や動的受入における一時データの保持・消去判定、および検証残余の正規バイト列化は、`necoherence` 経由で `neco-quotient` の規則を適用

## 初期構想 ( Laplan ) との関係

発端となったのは AT Protocol の Lexicon スキーマから各言語のコードを自動導出した際に直面した課題でした。スキーマ定義どおりに型とクライアントを導出すること自体は仕様として正しいものの、そのまま得られるのは個々の XRPC エンドポイントの呼び出し片に限られます。ところが利用者が実際に行いたいのは、リクエストの組み立て・送信・受信・復号・値の整形と受け渡しを毎回手作業で繋ぐ手順から離れて「認証情報を持っているので、このユーザーのプロフィールを取得したい」と目的を指定する呼び出し方です。ここで一連の呼び出しを「前の操作の出力の型と次の操作の入力の型を連結する列」として捉え直すと、手元にある値と認証状態から目的の型へ到達する経路の問題へ落とし込めます。

初期段階では、この発想を Petri net の到達可能性探索と 21 言語の双方向中間表現へ広げた構想が [barineco/laplan](https://github.com/barineco/laplan) ( アーカイブ済み ) として試みられました。その後の検討が深まる中で単一の中間表現へまとめる初期案はアーカイブし、実用プログラムから直接使える計算意味論とアダプター層を `necoherence` として切り出し、さらに型写像表現と 1 ステップの原子遷移を観測と商の概念へ抽象化した基盤を `neco-quotient` として分離しました。

現行のゴール・レシピ合成と五言語 SDK は、こうして責務を分離した基盤の上で構成し直したものです。この流れから整理された集合・依存関係・観測商の理論基盤は [Epistemic Foundations](https://barineco-lab.github.io/epistemic-foundations/) ( [導入](https://barineco-lab.github.io/epistemic-foundations/guide) ) にあります。

## 関連文書

- [構成と依存関係](architecture.md): ワークスペース内のクレート依存方向と外部基盤
- [Lexicon のコード生成](codegen.md): 入力スキーマの範囲、外部 upstream ファイルの取得、再生成手順
- [五言語 SDK の対応](languages.md): 各言語のモジュール対応表と実行環境要件
