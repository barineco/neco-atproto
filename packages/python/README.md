# neco-atproto (Python SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

AT Protocol Python SDK providing a thin HTTP client entry point, Lexicon-generated types and codecs, pure DRISL, CAR, and firehose decoders, XRPC wire codecs, permission-set evaluation, and multi-step workflow execution.

Requires Python 3.12 or later with `necoherence` 0.5.0 and `necoherence-http-adapter` 0.5.0.

## Installation

```sh
pip install ./packages/python
```

## Quickstart

Use `AtprotoClient` to log in, read profiles and timelines, publish posts, and fetch post threads:

```python
from neco_atproto import AtprotoClient

client = AtprotoClient("https://bsky.social")
authed, _session = client.login("alice.bsky.social", "app-password")
profile = authed.get_profile("alice.bsky.social")
post = authed.create_post("Hello from neco-atproto")
```

Use `call` for arbitrary XRPC operations and `run_recipe` for multi-step workflows. The pure wire codecs also work offline without a network layer:

```python
from neco_atproto import adapter, encode_query, operation_value

operation = operation_value("app.bsky.feed.searchPosts")
params = adapter.codec(operation.declaration["params"]).decoder({"q": "atproto"})
query = encode_query(operation, params)
```

## Modules

| Module | Role |
|---|---|
| `neco_atproto.client` | Thin HTTP client entry point (atomic session holder, generic calls, recipes, and typed errors) |
| `neco_atproto.lexicon` | Lexicon-derived types, value codecs, and type stubs (`lexicon.pyi`) |
| `neco_atproto.adapter` | Type descriptors, default-aware decoding, grapheme and rkey validation, and `NotMaterialized` lookup |
| `neco_atproto.drisl` | Pure deterministic CBOR decoder |
| `neco_atproto.car` | Pure bounded CAR v1 archive decoder |
| `neco_atproto.stream` | Firehose frame decoding and schema validation |
| `neco_atproto.wire` | XRPC request encoding, response decoding, and error classification |
| `neco_atproto.permission` | Permission-set admission, interpretation, and authorization |
| `neco_atproto.goals` | Multi-step workflow execution backed by `goals_catalog.json.gz` |
| `neco_atproto.network_binding` | Single-operation HTTP execution (`HttpNetworkExecutor`) and retry policy |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

Each client holds an atomic session state:

- `restore_session`: creates a new client from a saved session
- `with_bearer`: creates a new client with a bearer token
- `without_session`: creates a new anonymous client
- `login`: signs in and updates the held session
- `refresh_session_exchange`: refreshes the held session atomically
- `delete_session_exchange`: deletes and clears the held session

## Verification

```sh
python3 codegen/scripts/fetch-sources.py --group car-fixture
pip install -e "packages/python[dev]"
(cd packages/python && python3 -m pytest tests)
```

## License

[MIT License](../../LICENSE)
