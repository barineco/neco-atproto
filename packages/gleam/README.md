# neco_atproto (Gleam SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

Erlang-target Gleam package providing a thin HTTP client entry point, Lexicon-generated types and codecs, pure DRISL, CAR, and firehose decoders, XRPC wire codecs, permission-set evaluation, and multi-step workflow execution for AT Protocol.

It depends on Hex packages `necoherence` and `necoherence_http_adapter` (version 0.4.0).

## Quickstart

Use `neco_atproto/client` to log in, read profiles and timelines, publish posts, and fetch post threads:

```gleam
import gleam/option.{None}
import neco_atproto/client

pub fn post_greeting() {
  let assert Ok(anon) = client.new("https://bsky.social")
  let assert Ok(#(authed, _session)) =
    client.login(anon, "alice.bsky.social", "app-password")
  let assert Ok(_profile) = client.get_profile(authed, "alice.bsky.social")
  client.create_post(authed, "Hello from neco-atproto", None)
}
```

Use `client.call` for arbitrary XRPC operations and `client.run_recipe` for multi-step workflows.

Pure offline wire codecs remain available through the `lib` facade:

```gleam
import lib
import necoherence/exact_json as json

pub fn encode_timeline_query() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(op) = lib.wire_operation(context, "app.bsky.feed.getTimeline")
  lib.encode_query(op, json.JsonValueObj([#("limit", json.JsonValueNum(20))]))
}
```

## Modules

| Module | Role |
|---|---|
| `neco_atproto/client` | Thin HTTP client entry point (immutable client and session, generic calls, recipes, and helpers) |
| `lib` | Top-level facade re-exporting adapter, wire, pure decoders, permission, and HTTP execution |
| `neco_atproto/lexicon` | Lexicon-derived types and value codecs |
| `neco_atproto/adapter` | Type descriptors, default-aware decoding, grapheme and rkey validation, and `NotMaterialized` lookup |
| `neco_atproto/drisl` | Pure deterministic CBOR decoder |
| `neco_atproto/car` | Pure bounded CAR v1 archive decoder |
| `neco_atproto/stream` | Firehose frame decoding and schema validation |
| `neco_atproto/wire` | XRPC request encoding, response decoding, and error classification |
| `neco_atproto/permission` | Permission-set admission, interpretation, and authorization |
| `neco_atproto/goals` | Multi-step workflow execution backed by `priv/goals_catalog.json.gz` |
| `network_binding` | Single-operation HTTP execution (`http_executor`) and retry policy |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

## Verification

```sh
cd packages/gleam
gleam test
```

## License

[MIT License](../../LICENSE)
