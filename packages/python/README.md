# neco-atproto (Python SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

AT Protocol Python SDK providing Lexicon-generated types and codecs, pure DRISL, CAR, and firehose decoders, XRPC wire codecs, permission-set evaluation, and goal execution.

Requires Python 3.14 or later with `necoherence` 0.3.0 and its HTTP adapter.

## Installation

```sh
pip install ./packages/python
```

## Usage

```python
from neco_atproto import adapter, encode_query, operation_value

operation = operation_value("app.bsky.feed.searchPosts")
params = adapter.codec(operation.declaration["params"]).decoder({"q": "atproto"})
query = encode_query(operation, params)
```

## Modules

| Module | Role |
|---|---|
| `neco_atproto.lexicon` | Lexicon-derived types and value codecs |
| `neco_atproto.adapter` | Type descriptors, default-aware decoding, grapheme counts, and rkey validation |
| `neco_atproto.drisl` | Pure deterministic CBOR decoder |
| `neco_atproto.car` | Pure bounded CAR v1 archive decoder |
| `neco_atproto.stream` | Firehose frame decoding and schema validation |
| `neco_atproto.wire` | XRPC request encoding, response decoding, and error classification |
| `neco_atproto.permission` | Permission-set admission, interpretation, and authorization |
| `neco_atproto.goals` | Goal and recipe execution backed by `goals_catalog.json.gz` |
| `neco_atproto.network_binding` | Single-operation HTTP execution (`HttpNetworkExecutor`) and retry policy |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

## Verification

```sh
python3 codegen/scripts/fetch-sources.py --group car-fixture
pip install -e "packages/python[dev]"
(cd packages/python && python3 -m pytest tests)
```

## License

[MIT License](../../LICENSE)
