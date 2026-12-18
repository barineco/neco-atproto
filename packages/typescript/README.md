# neco-atproto (TypeScript SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

Node.js ESM SDK providing a thin HTTP client entry point, Lexicon-generated types and codecs, pure DRISL, CAR, and firehose decoders, XRPC wire codecs, permission-set evaluation, and multi-step workflow execution for AT Protocol.

Requires TypeScript 5 and Node 22 or later with `necoherence` 0.5.0 and `necoherence-http-adapter` 0.5.0.

## Build

```sh
cd packages/typescript
npm install
npm run build
```

## Quickstart

Use `AtprotoClient` with async calls to log in, read profiles and timelines, publish posts, and fetch post threads:

```ts
import { AtprotoClient } from "neco-atproto";

const client = new AtprotoClient("https://bsky.social");
const { client: authed } = await client.login("alice.bsky.social", "app-password");
const profile = await authed.getProfile("alice.bsky.social");
const post = await authed.createPost("Hello from neco-atproto");
```

Use `call` for arbitrary XRPC operations and `runRecipe` for multi-step workflows. Pure wire codecs also work offline:

```ts
import { encodeRequest } from "neco-atproto";

const request = encodeRequest("app.bsky.feed.getTimeline", { limit: 20 });
if (request.kind !== "failure") {
  console.log(request.method, request.path, request.query);
}
```

## Exports

The root entry point (`./dist/lib.js`) exposes namespace exports alongside flattened top-level exports.

### Namespace exports

| Namespace | Role |
|---|---|
| `lexicon` | Lexicon-derived types and value codecs |
| `adapter` | Type descriptors, default-aware decoding, grapheme and rkey validation, and `NotMaterialized` lookup |
| `goals` | Multi-step workflow execution backed by `goals_catalog.json.gz` |

### Top-level exports

| Area | Key symbols |
|---|---|
| Thin HTTP client | `AtprotoClient`, `ClientError` |
| Authenticated session types | `Session`, `LoginResult` |
| DRISL decoding | `decodeDrisl` (pure deterministic CBOR decoder) |
| CAR decoding | `decodeCar` (pure bounded CAR v1 archive decoder) |
| Stream decoding | `decodeFrame`, `decodeMessage` (firehose frame validation) |
| XRPC request wire | `encodeRequest` (XRPC request codec) |
| XRPC response wire | `decodeOutput`, `decodeError` (XRPC response and error codecs) |
| Permissions | `admitPermissionSetDocument`, `authorizePermissionSet` |
| Low-level HTTP execution | `FetchNetworkExecutor`, `executeNetworkOperation` |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

## Verification

```sh
cd packages/typescript
npm run build
npx --no-install vitest run
```

## License

[MIT License](../../LICENSE)
