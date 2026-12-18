# neco-atproto-docker-pds

[日本語](README-ja.md) | [Project overview](../../../README.md)

Container entrypoint binary (`pds`) that configures and runs a file-backed `neco-atproto-pds` server with firehose enabled from environment variables (workspace-only binary).

## Quickstart

Set the required environment variables and start the service with Docker Compose:

```sh
cd services/pds/docker
docker compose up -d
```

Verify readiness with `_health` or `describeServer`:

```sh
curl http://localhost:2583/xrpc/_health
curl http://localhost:2583/xrpc/com.atproto.server.describeServer
```

## Environment variables

### Required

| Variable | Description |
|---|---|
| `PDS_DATA_DIR` | Directory for durable state, blockstore, and repository keys (`/data/pds` in Compose) |
| `PDS_SERVER_DID` | Server DID (e.g. `did:web:pds.example.com`) |
| `PDS_JWT_SECRET` | 32-byte HS256 JWT secret as 64 hex chars (generate with openssl) |
| `PDS_PLC_SIGNING_KEY` | 32-byte secp256k1 PLC rotation key as 64 hex chars |
| `PDS_IDENTITY_RESOLVER_ENDPOINT` | XRPC origin for handle resolution |
| `PDS_PLC_DIRECTORY_ENDPOINT` | Origin-only URL for PLC operation submission and audit logs |

### Optional

| Variable | Default | Description |
|---|---|---|
| `PDS_PORT` | 2583 | Listen port bound on 0.0.0.0 |
| `PDS_ENDPOINT` | `http://localhost:2583` | Externally advertised PDS endpoint URL |
| `PDS_DID_PLC_URL` | `https://plc.directory` | PLC directory URL used to resolve DID documents |
| `PDS_AVAILABLE_USER_DOMAINS` | *(empty)* | Comma-separated domain suffixes allowed for handles |
| `PDS_CONTACT_EMAIL` | *(unset)* | Contact email exposed in server description responses |
| `PDS_ADMIN_PASSWORD` | *(unset)* | Password for Admin Basic auth (`admin:<password>`); keeps the raw value verbatim (including spaces), treats only an empty string as unset, and returns 401 on admin endpoints when unset |
| `PDS_INVITE_CODE_REQUIRED` | `false` | Require valid invite codes for account creation when set to exact lowercase "true" or "1" |

## Persistence

The server stores the following under `PDS_DATA_DIR`. The bundled Compose file mounts the named volume at `/data/pds` so data persists across container restarts:

- Metadata database (`redb`, schema v8): `pds-meta.redb`
- Blockstore (sharded): `repository-blocks/`
- Blob store (sharded): `blobs/`
- Event log: `events` table in `pds-meta.redb`
- Repository keys: `repository-keys/`

## License

[MIT License](../../../LICENSE)
