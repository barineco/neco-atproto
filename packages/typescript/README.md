# neco-atproto (TypeScript SDK)

[日本語](README-ja.md) | [Project overview](../../README.md)

Node.js ESM SDK providing Lexicon-generated types and codecs, pure DRISL, CAR, and firehose decoders, XRPC wire codecs, permission-set evaluation, and goal execution for AT Protocol.

Requires TypeScript 5 and Node 22 or later with `necoherence` 0.3.0 and its HTTP adapter.

## Build

```sh
cd packages/typescript
npm install
npm run build
```

## Usage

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
| `adapter` | Type descriptors, default-aware decoding, grapheme counts, and rkey validation |
| `goals` | Goal and recipe execution backed by `goals_catalog.json.gz` |

### Top-level exports

| Area | Key symbols |
|---|---|
| DRISL decoding | `decodeDrisl` (pure deterministic CBOR decoder) |
| CAR decoding | `decodeCar` (pure bounded CAR v1 archive decoder) |
| Stream decoding | `decodeFrame`, `decodeMessage` (firehose frame validation) |
| XRPC wire | `encodeRequest`, `decodeResponse` (XRPC codecs and error decoding) |
| Permissions | `admitPermissionSetDocument`, `authorizePermissionSet` |
| HTTP execution | `FetchNetworkExecutor`, `executeNetworkOperation` |

See [docs/languages.md](../../docs/languages.md) for cross-language correspondence and [docs/terminology.md](../../docs/terminology.md) for concept definitions.

## Verification

```sh
cd packages/typescript
npm run build
npx --no-install vitest run
```

## License

[MIT License](../../LICENSE)
