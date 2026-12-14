# December 2026 gateway update

## Changes

- Authenticated local container mode retains real JWT validation and production TLS guards.
- Owner-scoped connector onboarding and first-time tool review, with no automatic tool approvals.
- Immutable, expiring, exact-content publication reviews; autonomous private-exposed writes remain blocked.
- Configurable workbench fields, selected delegation/connector scope, and in-memory browser token renewal.
- Current GitHub issue-creation mapping and both conventional and modern MCP clients.
- Optional budgeted investigation loop with pinned source evidence, clearly distinguished model actions and controlled probes, and a pending human review.
- Optional SwitchYard session/approval bridge, disabled unless explicitly configured. Its contract tests use synthetic authority/provider implementations; this release does not establish a production GitHub App deployment.

## Validation and scope

The update is assembled and validated on December 14, 2026. Local validation includes types, lint, formatting, backend/console builds, 31 unit/property tests, 44 database integration tests, synthetic browser acceptance, real Keycloak login/renewal, and live GitHub reads. The investigation browser regression reuses the actual December 13 model-generated report; it does not spend more model budget or approve publication. See the dated [investigation evidence](investigation-demo.md) and [earlier acceptance record](validation.md) for the precise scope of live checks.

Only source, tests, documentation, migrations and explicitly synthetic incident fixtures are included. Credentials, environment files, signing/encryption keys, database stores, logs, generated reports, browser traces, screenshots from local runs and build outputs remain excluded under `.local/` or other ignored directories. The fake private marker in the synthetic incident is deliberately test data, not a working credential.

Docker validation is delegated to the repository's CI workflow when the local Docker daemon is unavailable. A passing local build is not a production deployment or capacity result. The model-generated publication remains pending owner review.

## Commit date provenance

At the maintainer's request, this update is grouped into logical commits whose **author dates are retrospectively distributed across December 2–14, 2026**. Committer timestamps record the actual integration time. These author dates do not represent organic day-by-day development, historical test execution, or earlier availability of these features. Dated acceptance records describe when the corresponding checks actually ran.
