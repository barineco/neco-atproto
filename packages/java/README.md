# neco-atproto (Java SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

Java 21 library providing Lexicon-generated types and codecs, pure DRISL, CAR, and firehose decoders, XRPC wire codecs, permission-set evaluation, and goal execution for AT Protocol.

Built with Gradle 9.8.1 against `necoherence` 0.3.0 and its HTTP adapter on Maven Central.

## Usage

```java
import neco.atproto.wire.Wire;
import necoherence.semantic.SemanticValues.Unit;

var opResult = (Wire.Success<Wire.Operation>) Wire.operation("app.bsky.feed.getTimeline");
Wire.Operation op = opResult.value();
var params = ((Wire.Success<Object>) op.decodeParameters("{\"limit\":20}")).value();
var req = ((Wire.Success<Wire.Request>) op.request(params, Unit.VALUE, null)).value();
```

## Classes and packages

| Class | Role |
|---|---|
| `neco.atproto.lexicon.Lexicon` | Lexicon-derived types and value codecs |
| `neco.atproto.adapter.Adapter` | Type descriptors, default-aware decoding, grapheme counts, and rkey validation |
| `neco.atproto.stream.Drisl` | Pure deterministic CBOR decoder |
| `neco.atproto.stream.Car` | Pure bounded CAR v1 archive decoder |
| `neco.atproto.stream.Stream` | Firehose frame decoding and schema validation |
| `neco.atproto.wire.Wire` | XRPC request encoding, response decoding, and error classification |
| `neco.atproto.permission.Permission` | Permission-set admission, interpretation, and authorization |
| `neco.atproto.goals.Goals` | Goal and recipe execution backed by `goals_catalog.json.gz` |
| `neco.atproto.network.NetworkBinding` | Single-operation HTTP execution (`JavaNetworkExecutor`) and retry policy |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

## Build and verification

Compile the library and smoke classes:

```sh
cd packages/java
./gradlew build
```

The smoke tests (including `CodecSmoke` against the fetched CAR fixture) run via `./release-gate.sh` from the repository root.

## License

[MIT License](../../LICENSE)
