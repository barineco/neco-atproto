# neco-atproto-pds-cli

[日本語](README-ja.md) | [Project overview](../../README.md)

Command-line tool for running a local development AT Protocol Personal Data Server (PDS), creating test accounts, and inspecting server status on macOS and Linux. Includes built-in local PLC DID document hosting so you can test account creation, login, posting, and restart recovery offline.

## Installation

Run the installer from the repository root. By default it builds the release profile into `$HOME/.local/bin/neco-atproto-pds-cli`; pass `--dev` to install the debug binary instead (applying an ad-hoc code signature on macOS).

```sh
cli/pds/scripts/install-neco-atproto-pds-cli
export PATH="$HOME/.local/bin:$PATH"
```

Pass an optional destination directory as the final argument to override the install path:

```text
install-neco-atproto-pds-cli [--dev] [DESTINATION]
```

## Quickstart

Start a local PDS on port 2583 and create a local account from a second terminal (password is read via hidden terminal input):

```sh
# Terminal 1: start with persistent file storage (Ctrl-C stops)
neco-atproto-pds-cli serve

# Terminal 2: create a local development account using a .test handle
neco-atproto-pds-cli create-account --handle alice.test --host http://127.0.0.1:2583
```

Verify readiness with `describeServer`:

```sh
curl http://127.0.0.1:2583/xrpc/com.atproto.server.describeServer
```

## Commands and REPL

Core actions work both via direct invocation and inside the interactive REPL. Running with no arguments starts the REPL when stdin is a terminal, or prints help when stdin is non-interactive.

| Command | Direct | REPL | Purpose |
|---|---|---|---|
| `serve [OPTIONS]` | Yes | Yes | Start local PDS on loopback (port, data-dir, memory, verbose; default port 2583) |
| `create-account --handle HANDLE [--host URL]` | Yes | Yes | Create an account with hidden password prompt and print DID/handle JSON |
| `status [--verbose\|-v]` | No | Yes | Show managed PDS status (verbose adds live probe and thread state) |
| `stop` | No | Yes | Stop the PDS running inside the REPL |
| `repl` | Yes | No | Start the interactive REPL explicitly |
| `completions fish` | Yes | No | Print Fish shell completion definitions |
| `version` / `--version` | Yes | Yes | Print version, Git revision, and build profile |
| `help` / `--help` | Yes | Yes | Print command list |
| `exit` / `quit` | No | Yes | Stop any running PDS and exit the REPL |

In REPL mode, the managed PDS stays active while you inspect status, create accounts, or stop the server. Pass `--verbose` (or `-v`) for read-only diagnostics covering storage mode, persistence status, and readiness probe results.

## Storage modes

Choose one of three storage lifetimes (`--memory` and `--data-dir` are mutually exclusive):

| Mode | Option | Storage and lifetime |
|---|---|---|
| Default file storage | *(none)* | Persists under `$XDG_STATE_HOME/necosystems/neco-atproto/pds` (or home state dir) |
| Custom file directory | `--data-dir PATH` | Persists at `PATH` |
| Ephemeral memory | `--memory` | Kept in memory only and discarded on stop |

File storage persists the JWT secret, PLC signing key, local PLC directory state, repository keys, blockstore, and PDS state under the directory. New accounts start with a signed initial commit and emit initial identity, account, commit, and sync events immediately available via `subscribeRepos` and `getRepo`.

## Local workflow with `neco-atproto-cli`

Because the local PDS also serves `GET /did:plc:<id>` from its embedded local PLC directory, you can point both the PDS endpoint and PLC directory of [neco-atproto-cli](../atproto/README.md) to the local PDS URL:

```sh
# Terminal 1: start PDS with a disposable directory
export DEV_DIR="$(mktemp -d)"
neco-atproto-pds-cli serve --port 2583 --data-dir "$DEV_DIR/pds"

# Terminal 2: create account, configure client CLI, and log in
export XDG_CONFIG_HOME="$DEV_DIR/config"
export XDG_STATE_HOME="$DEV_DIR/state"
neco-atproto-pds-cli create-account --handle alice.test --host http://127.0.0.1:2583
neco-atproto-cli config set pds-endpoint http://127.0.0.1:2583
neco-atproto-cli config set plc-directory http://127.0.0.1:2583
neco-atproto-cli login app-password alice.test
neco-atproto-cli whoami
```

Stopping the server with Ctrl-C and restarting with the same data directory and port preserves accounts, repositories, and active sessions.

## License

[MIT License](../../LICENSE)
