# Local acceptance evidence — December 10, 2026

This record describes checks executed against the local working tree. It does not establish hosted CI, a production deployment, production capacity, or an independent security audit.

| Check                                                 | Observed result                                                                                                                        |
| ----------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run check`                                       | Passed: types, lint, 18 unit/property tests, backend and console builds                                                                |
| `npm run format:check`                                | Passed                                                                                                                                 |
| Dedicated CockroachDB integration suite               | 40 passed                                                                                                                              |
| Chrome synthetic console acceptance                   | 2 passed                                                                                                                               |
| Real Keycloak PKCE browser login and refresh exchange | Passed                                                                                                                                 |
| Live GitHub MCP provider preflight                    | Discovered all three upstream definitions and listed repository issues; no writes                                                      |
| Combined Keycloak + GitHub browser acceptance         | Passed: policy edit, encrypted connector onboarding, initial tool approvals, real repository read, denied write and audit verification |
| Real GitHub issue creation                            | Passed on the authorized private `kashishdesai01/scoped-gateway-demo` repository; exactly one issue after repeated approval            |
| Synthetic reviewed publication                        | Passed, including repeated approval/result replay and persistent private exposure                                                      |

Live read-only target: `kashishdesai01/MCP-Gateway`. Full read/review/publish target: private `kashishdesai01/scoped-gateway-demo`. [Acceptance issue #1](https://github.com/kashishdesai01/scoped-gateway-demo/issues/1) contains only the exact authorized synthetic title and body. The repository was empty before the run; GitHub listed exactly one issue after repeated approval. The combined write-enabled browser test passed in 18.3 seconds, its audit chain verified, and the delegation retained `read_private=true`. A subsequent fresh real-login browser check attempted an ordinary write after publication: it was denied with `private_to_external_sink`, and the audit chain verified again. The existing GitHub CLI credential was used in memory; connector credentials were encrypted by the actual onboarding endpoint. Live browser traces were disabled. No credential values or raw repository results are stored in this report.

The integration suite exercises restricted runtime permissions, cross-owner isolation, JWT challenges, revocation, concurrent admission, failed audit storage, subprocess SIGKILL after a synthetic remote effect, unknown-outcome recovery, protocol framing, conventional MCP initialization, immutable review payloads, expiry, stale policies and reapproved tool definitions, simultaneous approvals and replay. Initial tool connection does not approve any capability. Agent-supplied approval fields are rejected.

The browser flow exposed and fixed a CockroachDB `INT` serialization mismatch that previously prevented policy editing. A round-trip regression test verifies numeric API versions and rejection of stale edits. Test fixtures isolate policy history between runs without adding any production reset route.

Human-reviewed publication is an explicit extension of the trust boundary: an owner can authorize one exact publication when both policies permit it. Agents retain the private-write prohibition, and exposure is never cleared. Giving an agent the owner's admin token defeats the human distinction. Existing policies remain unchanged unless the owner explicitly edits them.

Initial identity provisioning and IdP configuration still require an operator. The deployment remains local and uses development Keycloak and a loopback insecure database. GitHub connection uses a token, not a GitHub App installation flow. KMS rotation, production operations, general semantic DLP and arbitrary MCP tools remain outside the validated scope.

See [presentation guide](demo-guide.md), [runbook](runbook.md), and [threat model](threat-model.md).
