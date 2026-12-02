# Contributing

## Scope

`neco-atproto` is a research publication of AT Protocol crates and generated multi-language SDK artifacts. Prefer small, technically justified changes over speculative rewrites.

## Development Checks

From the workspace root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The release gate runs the checks above and each language pack's own tests (Python, TypeScript, Gleam, Java) with one command:

```sh
./release-gate.sh
```

The SDK consumer fixture verifies the library as an independent consumer:

```sh
cargo test --manifest-path packages/rust/tests/fixtures/sdk-consumer/Cargo.toml
```

## Pull Requests

- Keep changes narrowly scoped and technically justified.
- Update README files when public behavior changes.
- Avoid silent fallbacks at public API boundaries.
- Prefer tests for bug fixes and new public behavior.

## Notes

- This tree publishes protocol crates and saved SDK packs.
- Contributions here cover the protocol crates and the saved SDK pack contents.
- Local path dependencies may use versions for workspace resolution.
