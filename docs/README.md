# neco-atproto 文書

[neco-atproto の概要](../README-ja.md)

このディレクトリには、リポジトリの構成、用語定義、ゴールと基盤の関係、五言語 SDK の対応、コード生成手順、PDS の仕様、および検証と信頼根拠があります。

- [構成と依存関係](architecture.md): 各層の責務と依存方向、クレートの区分
- [用語索引](terminology.md): ゴール・レシピ、DRISL、CAR、MST、権限集合など主要概念の定義
- [ゴール・レシピと基盤構成](goals-and-foundations.md): ゴールとレシピの仕組み、および necoherence・neco-quotient との関係
- [五言語 SDK の対応](languages.md): 五言語のモジュール対応表、実行環境要件、および Rust 固有拡張
- [Lexicon のコード生成](codegen.md): 対象スキーマの範囲、外部 upstream ファイルの取得手順、生成物の一覧
- [PDS の仕様](pds.md): エンドポイント一覧、永続スキーマ版 6、および PLC 更新と firehose 再送
- [検証と信頼根拠](verification.md): 相互運用テスト、暗号・符号化の差分検証、境界ファジングの再現手順
