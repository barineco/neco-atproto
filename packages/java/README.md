# neco-atproto (Java SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

Java 21 library providing a thin HTTP client entry point, Lexicon-generated types and codecs, pure DRISL, CAR, and firehose decoders, XRPC wire codecs, permission-set evaluation, and multi-step workflow execution for AT Protocol.

Built with Gradle 9.8.1 against Maven Central artifacts `necoherence` and `necoherence-http-adapter` (version 0.5.0).

## Quickstart

Use `AtprotoClient` to log in, read profiles and timelines, publish posts, and fetch post threads:

```java
import neco.atproto.client.AtprotoClient;

AtprotoClient client = AtprotoClient.connect("https://bsky.social");
AtprotoClient.LoginResult login = client.login("alice.bsky.social", "app-password");
var profile = login.client().getProfile("alice.bsky.social");
var post = login.client().createPost("Hello from neco-atproto");
```

Use `call` for arbitrary XRPC operations and `runRecipe` for multi-step workflows. Pure wire codecs also work offline:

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
| `neco.atproto.client.AtprotoClient` | Thin HTTP client entry point (atomic session holder, generic calls, recipes, and quickstart helpers) |
| `neco.atproto.lexicon.Lexicon` | Lexicon-derived types and value codecs |
| `neco.atproto.adapter.Adapter` | Type descriptors, default-aware decoding, grapheme and rkey validation, and `NotMaterialized` lookup |
| `neco.atproto.stream.Drisl` | Pure deterministic CBOR decoder |
| `neco.atproto.stream.Car` | Pure bounded CAR v1 archive decoder |
| `neco.atproto.stream.Stream` | Firehose frame decoding and schema validation |
| `neco.atproto.wire.Wire` | XRPC request encoding, response decoding, and error classification |
| `neco.atproto.permission.Permission` | Permission-set admission, interpretation, and authorization |
| `neco.atproto.goals.Goals` | Multi-step workflow execution backed by `goals_catalog.json.gz` |
| `neco.atproto.network.NetworkBinding` | Single-operation HTTP execution (`JavaNetworkExecutor`) and retry policy |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

Each client holds an atomic session state:

- `restoreSession`: creates a new client from a saved session
- `withBearer`: creates a new client with a bearer token
- `withoutSession`: creates a new anonymous client
- `login`: signs in and updates the held session
- `refreshSessionExchange`: refreshes the held session atomically
- `deleteSessionExchange`: deletes and clears the held session

## Build and verification

Compile the library and smoke classes:

```sh
cd packages/java
./gradlew build
```

The smoke suites include `ClientSmoke` and `CodecSmoke` against the fetched CAR fixture.

Run the full verification suite from the repository root via `./release-gate.sh`.

## License

[MIT License](../../LICENSE)
