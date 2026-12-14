# Presentation guide

Scoped is a policy enforcement and audit control plane for repository agents. The presentation should show real decisions and their evidence, without suggesting that a model or a regex determines whether text is safe.

## Meaningful investigation walkthrough

For the stronger demo, use http://localhost:3200: **Open investigation workspace → Investigations → select the ready run → Review this finding for publication**. The real model investigated an executable duplicate-charge bug, cited private GitHub source, attempted ordinary publication, and was blocked. A separately labeled deterministic leak probe was also blocked. The useful generated report is pending human review. See [investigation demo and recorded evidence](investigation-demo.md).

This separate workspace uses local signed demo identity, real GitHub and OpenAI, and deliberately synthetic incident data. The Keycloak workspace below remains at port 3100.

## Validated live workspace

The private [scoped-gateway-demo repository](https://github.com/kashishdesai01/scoped-gateway-demo) has [acceptance issue #1](https://github.com/kashishdesai01/scoped-gateway-demo/issues/1), published through the real Keycloak/GitHub browser flow with exact-content owner approval. Repeating approval returned the cached result and created no second issue. In the real-login workspace, select **Workflow investigator** and the latest **live-… · GitHub** connector. Its policies are scoped to this private repository. Exposure and audit have deliberately been retained.

## Five-minute walkthrough

1. **Identity and scope:** Sign in through the real Keycloak workspace at http://localhost:3100. Show the delegation selector, signed ownership boundary, policy version and exposure status. Owner workbench actions are explicit administrative actions; MCP agents retain their signed identity binding.
2. **Approved capabilities:** Show the GitHub connector and its approved tool definitions. Explain that a changed definition blocks execution until reviewed. New connections grant no automatic tools. Use the synthetic workspace at http://localhost:3000 as an offline fallback, clearly labeled synthetic.
3. **Useful access:** Select a connector and enter an actual repository and file path, or list its issues. GitHub reads are conservatively treated as private. The exposure label persists across calls and token refresh.
4. **Block exfiltration:** Enter a harmless issue title/body and execute it normally after the read. Show `private_to_external_sink`. The backend enforces this even if the caller asks to ignore it.
5. **Controlled release:** If both policies explicitly permit reviewed release, select **Prepare publication for review**, inspect the exact destination/title/body, check the authorization box and publish. Only use an authorized test repository. The gateway consumes one bound operation; repeated approval replays its result. Exposure remains private and subsequent autonomous writes still deny.
6. **Evidence:** Open Audit trail for that delegation and verify the hash chain. Expand the dispatch event to show actor, exact-argument commitment, policy version, pin hash and review identity. Explain unknown outcomes: no automatic duplicate publication after a lost response.

The human reviewer is trusted. Approval is an explicit release of exactly the shown data, not an automated assertion that it is secret-free. Do not give an agent the owner's admin token.

## Start and rehearse

```sh
npm run check
npm run format:check
# Start database separately if needed (admin HTTP uses 18082).
DEMO_DATABASE_NAME=gateway_presentation npm run demo
# In another terminal, with the database already running:
npm run demo:oidc
```

The local Keycloak test login is `operator`; its generated password is in `.local/oidc-test.env`. Do not put it in slides or publish browser traces. The synthetic presentation database is separate from the regular demo database. Restarting does not reset exposure or audit.

```sh
TEST_DATABASE_URL='postgresql://root@127.0.0.1:26267/gateway_test?sslmode=disable' npm run test:integration
npm run test:browser
set -a
source .local/oidc-test.env
set +a
npm run test:oidc
LIVE_GITHUB_REPO=owner/repository npm run test:live
```

The live browser test changes local workspace policies, connects an encrypted GitHub credential and approves definitions, then performs a live read and verifies a blocked write. It uses `GITHUB_TOKEN` or the existing `gh` login in memory. It does not write to GitHub unless `LIVE_GITHUB_WRITE=1` is explicitly supplied. The write-enabled test publishes one synthetic acceptance issue and repeats approval to verify replay. Use a disposable authorized target, not a customer's repository.

## Deployment and claims

Initial user/agent identity binding and IdP configuration still require an operator. The UI supports connecting GitHub and approving tools after that bootstrap; it is not self-service organization registration or GitHub App OAuth installation. See the runbook for trusted provisioning, separate restricted runtime grants, verified TLS, migrations and keys.

The demo uses local development Keycloak and a loopback insecure database. Live GitHub behavior does not establish production deployment readiness. Do not claim complete prompt-injection prevention, semantic DLP, arbitrary MCP compatibility, exactly-once remote execution, externally anchored audit integrity, or production scale. Three repository operations are intentionally supported.
