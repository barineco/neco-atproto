# neco-atproto-cli

[日本語](README-ja.md) | [Project overview](../../README.md)

Command-line client for AT Protocol and Bluesky on macOS and Linux. Log in with OAuth or an app password, read profiles, timelines, threads, and notifications, publish text posts, run catalog goals, or work inside an interactive REPL.

## Installation

Run the installer from the repository root. It builds a release binary with the current Git revision embedded and installs it to `$HOME/.local/bin/neco-atproto-cli` (applying an ad-hoc code signature on macOS).

```sh
cli/atproto/scripts/install-neco-atproto-cli
export PATH="$HOME/.local/bin:$PATH"
```

## Quickstart

After logging in, inspect your account, browse your timeline, and publish posts directly from the terminal:

```sh
neco-atproto-cli login bsky.app
neco-atproto-cli whoami
neco-atproto-cli timeline --limit 20
neco-atproto-cli post "Hello from neco-atproto"
```

To log in with an app password instead of a browser, pass a handle or DID and enter the app password at the hidden prompt:

```sh
neco-atproto-cli login app-password account.example.com
```

## Main commands

Every subcommand accepts `--help` (`-h`). Running with no arguments opens the interactive REPL when stdin is a terminal, or prints help when stdin is non-interactive.

| Command | Purpose |
|---|---|
| `login HANDLE [--no-browser]` | Browser OAuth 2.0 + DPoP login |
| `login app-password IDENTIFIER` | App-password session login |
| `whoami [--verbose\|-v]` | Show active DID and handle verification status |
| `logout [--force\|-f]` | Revoke remote bearer session and remove local session file |
| `profile [ACTOR] [--json]` | Show a profile (defaults to the active account) |
| `timeline [--limit N] [--cursor C] [--json]` | Read timeline posts (1 to 100 items) |
| `thread URI [--depth N] [--json]` | Read a post thread (depth 0 to 1000) |
| `notifications [--limit N] [--cursor C] [--json]` | List notifications (1 to 100 items) |
| `post [--yes\|-y] [--] TEXT` | Publish a text post (prompts before posting by default) |
| `goal [GOAL ...]` | List or execute catalog goals |
| `config <get\|set\|unset\|list\|path>` | Read or update endpoint and behavior settings |
| `repl` | Start the interactive REPL explicitly (exit or quit leaves) |
| `version` / `--version` | Print package version and embedded Git revision |

## Login and sessions

Both OAuth and app-password sessions are saved atomically with file mode `0600`. When a read, post, or goal command encounters an expired access token, the CLI refreshes the session once automatically and retries the request.

- OAuth login: binds a loopback callback server, opens the default browser, and waits up to 300 seconds with scope `atproto transition:generic` (pass `--no-browser` over SSH to open the displayed URL manually after forwarding the callback port).
- Session file paths (pending OAuth state uses `pending-<id>.json` in the same directory):

```text
With XDG_STATE_HOME: $XDG_STATE_HOME/necosystems/neco-atproto/cli/active.json
Default:             $HOME/.local/state/necosystems/neco-atproto/cli/active.json
```

- Inspection: `whoami --verbose` prints the session endpoint and auth mode on a second line.
- Logout: when the server is unreachable during an app-password logout, the CLI prompts before removing the local file; pass `--force` to remove it immediately.

## Reading, posting, and catalog goals

The read commands (profile, timeline, thread, and notifications) output human-readable summaries with pagination cursors by default. Pass `--json` to print the validated JSON response body.

`post` prints a preview on stderr and prompts `[y/N]` before publishing by default:

- Skip confirmation once: pass `--yes` or `-y`
- Disable the default prompt: set `confirm-post` to `false` in configuration
- Leading-hyphen text: place `--` before the post text

`goal` inspects and runs goals and recipes (single- and multi-step XRPC workflows; see [docs/goals-and-foundations.md](../../docs/goals-and-foundations.md)) in the SDK catalog:

```sh
neco-atproto-cli goal
neco-atproto-cli goal profile.current
neco-atproto-cli goal app.bsky.feed.getTimeline --input 'operation.params={"limit":5}'
neco-atproto-cli goal com.atproto.repo.uploadBlob --input-file operation.input=image.png --media-type operation=image/png
neco-atproto-cli goal session.current --recipe session.current.refresh
```

| Option | Purpose |
|---|---|
| `--recipe RECIPE` | Select a specific recipe for a multi-recipe goal |
| `--input PORT=JSON` | Provide a Lexicon JSON value for an input port |
| `--input-file PORT=PATH` | Read a port value from a file (raw bytes for binary ports, JSON otherwise) |
| `--media-type SITE=TYPE` | Media type for a site sending a raw body |
| `--output-file PATH` | Save displayed output or binary response bytes to a file |

Use `--input-file` for sensitive inputs such as passwords to keep them separate from shell history.

## Configuration and local PDS development

Settings are stored as JSON in `$XDG_CONFIG_HOME/necosystems/neco-atproto/config.json` (or `$HOME/.config/necosystems/neco-atproto/config.json`).

| Key | Default | Purpose |
|---|---|---|
| `appview-endpoint` | `https://public.api.bsky.app` | Public AppView endpoint |
| `pds-endpoint` | `https://bsky.social` | PDS endpoint for handle resolution and login |
| `plc-directory` | `https://plc.directory` | PLC directory for DID documents |
| `confirm-post` | `true` | Enable or disable confirmation before posting |

Pointing `pds-endpoint` to a loopback host automatically selects development mode for local handles and HTTP connections. Because [neco-atproto-pds-cli](../pds/README.md) also serves its built-in local PLC directory on port 2583, point both settings to the same local URL:

```sh
export XDG_CONFIG_HOME=/path/to/disposable/config
export XDG_STATE_HOME=/path/to/disposable/state
neco-atproto-cli config set pds-endpoint http://127.0.0.1:2583
neco-atproto-cli config set plc-directory http://127.0.0.1:2583
neco-atproto-cli login app-password alice.test
```

## Exit codes

Results go to stdout and diagnostics go to stderr. Argument or usage errors exit with 2; runtime, configuration, authentication, or network failures exit with 1.

## License

[MIT License](../../LICENSE)
