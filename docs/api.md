# API

All authenticated routes use `Authorization: Bearer <access_token>`. Browser writes accept only the configured resource origin. Bodies are bounded at 64 KiB. No cookie authentication or ambient browser credentials are used.

## MCP

`POST /mcp` serves the modern MCP 2026-07-28 per-request protocol and stateless Streamable HTTP initialization for 2025-11-25 / 2025-06-18 clients through the official SDK. Both paths use the same authentication, schemas and admission engine. Modern requests require consistent protocol metadata and method/name headers. Conventional clients can use the initialize handshake. Server-side sessions, legacy SSE endpoints and arbitrary older revisions are not promised.

Supported tool names are `<connector-name>__list_issues`, `<connector-name>__get_file_contents`, and `<connector-name>__create_issue`. All require `operationId` (UUID), `owner`, and `repo`. File reads also require `path`; issue creation requires `title` and `body`. Unknown arguments deny. The operation ID is not forwarded to the upstream.

Repeating the same completed call replays the retained encrypted result. Conflicting inputs deny. Pending and unknown calls deny without dispatch. There is no generic exactly-once guarantee for a newly chosen operation ID.

`GET /.well-known/oauth-protected-resource/mcp` and the root metadata alias advertise the exact resource URI, issuer, and scope. Missing/invalid tokens return 401 with a metadata challenge; insufficient scope returns 403.

## Admin

All routes additionally require `gateway-admin` and a provisioned user matching the signed issuer and subject. Access is restricted to that user's records.

| Method | Route                                  | Purpose                                                                                 |
| ------ | -------------------------------------- | --------------------------------------------------------------------------------------- |
| GET    | `/admin/v1/state`                      | Own delegations/connectors/pins and latest 100 operations/events                        |
| PATCH  | `/admin/v1/delegations/:id`            | Revoke with `{ "enabled": false }`                                                      |
| PUT    | `/admin/v1/delegations/:id/policy`     | Save `{ version, agentPolicy, ownerPolicy }`; validates both and checks current version |
| POST   | `/admin/v1/simulate`                   | Evaluate `{ delegationId, tool, repo }` against current security state without dispatch |
| GET    | `/admin/v1/connectors/:id/tools/:tool` | Fetch current definition and canonical hash for review                                  |
| PUT    | `/admin/v1/connectors/:id/tools/:tool` | Approve `{ expectedHash }`; refetch and reject a changed hash                           |
| GET    | `/admin/v1/delegations/:id/verify`     | Recompute audit chain against retained head                                             |

## Operations

`GET /health/live` is process liveness; `GET /health/ready` requires database/schema access. Neither proves upstream availability. `GET /metrics` requires an admin token and exposes bounded-cardinality tool outcomes and latency histograms. Do not put subject IDs, tool arguments, or tokens into metric labels.

`/demo/login` and `/demo/jwks` exist only when the application is explicitly constructed with local demo identity. The production entrypoint forbids demo identity. `/auth/config` supplies public issuer/client/resource configuration to the console.

## Owner workbench and publication

These routes require a signed `gateway-admin` role and a provisioned owner. They only access that owner's delegations. They do not accept a delegation-selection header on MCP requests or alter agent JWT identity. The workbench invokes the same admission engine as MCP, with an explicit owner actor in dispatch audit.

- `POST /admin/v1/connectors`: `{name, token, delegationId}`. Verifies GitHub MCP discovery, encrypts the token, and links the connector to an owned enabled delegation. No tools are auto-approved. Only the fixed GitHub endpoint is supported.
- `POST /admin/v1/delegations/:id/call`: `{connector, tool, args}`. Executes under the selected owned delegation with the usual policies, pins, taint, operation identities and audit. This route does not itself override the private-write boundary.
- `POST /admin/v1/delegations/:id/publications`: `{connector, args}`. Validates `create_issue` arguments, checks policies for reviewed release, and creates an encrypted immutable review. Returns `{id, operationId, payload, payloadDigest, connector, delegationId, expiresInSeconds}`. Preparing a review does not publish.
- `POST /admin/v1/publications/:id/publish`: `{expectedDigest}`. Explicitly authorizes the stored exact payload. No changed arguments are accepted. Admission rechecks expiry, policy version, tool hash, ownership, revocation and both policies. Review consumption and dispatch intent commit atomically. Repeated approval replays a completed result; uncertain effects are never automatically repeated.

`GET /admin/v1/state` also returns connector/delegation `links` and `supportedTools`, allowing first-time review of tools that have no pins. Review payloads are not included in the general state endpoint.

## Optional SwitchYard bridge

Setting `SWITCHYARD_AUTHORITY_URL` explicitly enables `/switchyard/mcp` and session-scoped artifact downloads at `/switchyard/artifacts/:id`. This is separate from ordinary repository delegation calls and requires its own resource audience, signed workload/session binding, authority service secret and approval JWKS. The bridge exposes bounded CI-log, pinned archive, pull-request, triage-report and draft-fix operations; writes require an exact-action approval proof and the external authority's durable admission decision. GitHub App credentials are encrypted connector records, and installation tokens request operation-specific repository permissions.

The adapter is disabled by default. Its synthetic contract tests do not establish a live GitHub App installation, deployed authority service or production sandbox. Configure `SWITCHYARD_RESOURCE_URI`, `SWITCHYARD_INTERNAL_SECRET`, `SWITCHYARD_APPROVAL_JWKS`, `SWITCHYARD_GITHUB_CONNECTOR_ID` and `SWITCHYARD_ARTIFACT_ROOT` only within that separately provisioned deployment.
