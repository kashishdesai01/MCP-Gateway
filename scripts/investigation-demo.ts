// Dedicated local-identity workspace; real GitHub and optional real model calls.
// The original Keycloak workspace and all its exposure/history remain untouched.
import { readFile, mkdir } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { Database } from '../src/db.js';
import { config } from '../src/config.js';
import { seal, unseal } from '../src/crypto.js';
import { assertRuntimePermissions } from '../src/runtime-permissions.js';
import { Gateway } from '../src/gateway.js';
import { McpUpstream } from '../src/upstream.js';
import { createApp } from '../src/app.js';
import { demoIdentity } from '../src/demo-identity.js';
import { InvestigationService } from '../src/investigation.js';
import { localKeys } from './local-keys.js';
import { migrate } from './migrate.js';
import { provisionRuntime } from './runtime-role.js';
import { defaultPolicy } from '../src/policy.js';
import { appendAudit } from '../src/audit.js';

await mkdir('.local', { recursive: true });
if (process.env.OPENAI_ENV_FILE) process.loadEnvFile(process.env.OPENAI_ENV_FILE);
if (!process.env.OPENAI_API_KEY)
  throw new Error('Set OPENAI_API_KEY or OPENAI_ENV_FILE; no mock model is substituted.');
const keys = await localKeys('.local/investigation-keys.json');
const rootUrl =
  process.env.DEMO_DATABASE_URL ?? 'postgresql://root@127.0.0.1:26267/defaultdb?sslmode=disable';
const root = new Database(rootUrl);
await root.pool.query('CREATE DATABASE IF NOT EXISTS gateway_investigation');
await root.close();
const database = new URL(rootUrl);
database.pathname = '/gateway_investigation';
const c = config({
  MODE: 'demo',
  AUTH_MODE: 'demo',
  PORT: '3200',
  DATABASE_URL: database.toString(),
  AUTH_ISSUER: 'http://localhost:3200/demo',
  AUTH_JWKS_URL: 'http://127.0.0.1:3200/demo/jwks',
  RESOURCE_URI: 'http://localhost:3200/mcp',
  CREDENTIAL_MASTER_KEY: keys.master,
  AUDIT_HMAC_KEY: keys.audit,
});
const db = new Database(database.toString());
await migrate(db);
const sourceDbUrl = new URL(rootUrl);
sourceDbUrl.pathname = '/gateway_oidc_demo';
const sourceDb = new Database(sourceDbUrl.toString());
const prior = (
  await sourceDb.pool.query(`SELECT c.* FROM connectors c
  WHERE c.kind='github' AND c.owner_id='10000000-0000-4000-8000-000000000001' AND c.enabled=true AND EXISTS (SELECT 1 FROM tool_pins p WHERE p.connector_id=c.id)
  ORDER BY c.name DESC LIMIT 1`)
).rows[0];
if (!prior) throw new Error('Connect and approve GitHub in the original workspace first.');
const oldKeys = JSON.parse(await readFile('.local/oidc-demo-keys.json', 'utf8'));
const credential = unseal<{ token: string }>(
  Buffer.from(oldKeys.master, 'hex'),
  prior.credential,
  `connector:${prior.id}`,
);
const pins = (
  await sourceDb.pool.query('SELECT * FROM tool_pins WHERE connector_id=$1', [prior.id])
).rows;
await sourceDb.close();
const ids = {
  owner: '10000000-0000-4000-8000-000000000001',
  delegation: '20000000-0000-4000-8000-000000000003',
  connector: '30000000-0000-4000-8000-000000000003',
};
const policy = defaultPolicy.replace(
  'context.repo == "demo/public" || context.repo == "demo/private"',
  'context.repo == "kashishdesai01/scoped-gateway-demo"',
);
await db.tx(async (tx) => {
  await tx.query(
    "INSERT INTO users VALUES($1,$2,'demo-owner','Local demo owner') ON CONFLICT DO NOTHING",
    [ids.owner, c.AUTH_ISSUER],
  );
  await tx.query(
    `INSERT INTO connectors(id,owner_id,name,kind,endpoint,credential)
    VALUES($1,$2,'incident-repo','github',$3,$4) ON CONFLICT(id) DO NOTHING`,
    [
      ids.connector,
      ids.owner,
      prior.endpoint,
      seal(c.masterKey, credential, `connector:${ids.connector}`),
    ],
  );
  await tx.query(
    `INSERT INTO delegations(id,owner_id,agent_name,issuer,subject,client_id,agent_policy,owner_policy)
    VALUES($1,$2,'Repository investigator',$3,'investigation-worker','investigation-agent',$4,$4) ON CONFLICT DO NOTHING`,
    [ids.delegation, ids.owner, c.AUTH_ISSUER, policy],
  );
  await tx.query('INSERT INTO delegation_connectors VALUES($1,$2) ON CONFLICT DO NOTHING', [
    ids.delegation,
    ids.connector,
  ]);
  await tx.query('INSERT INTO policy_versions VALUES($1,1,$2,$2,$3,now()) ON CONFLICT DO NOTHING', [
    ids.delegation,
    policy,
    ids.owner,
  ]);
  for (const pin of pins) {
    const inserted = await tx.query(
      `INSERT INTO tool_pins(connector_id,tool_name,approved_hash,definition,approved_by)
      VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING tool_name`,
      [ids.connector, pin.tool_name, pin.approved_hash, pin.definition, ids.owner],
    );
    if (inserted.rowCount)
      await appendAudit(tx, ids.delegation, {
        kind: 'tool_approval_imported',
        tool: pin.tool_name,
        hash: pin.approved_hash,
        sourceConnectorId: prior.id,
        actor: ids.owner,
      });
  }
});
await provisionRuntime(db);
await db.close();
database.username = 'gateway_runtime';
const runtime = new Database(database.toString());
await assertRuntimePermissions(runtime);
const gateway = new Gateway(runtime, c, new McpUpstream(c));
await gateway.recover();
const recovery = setInterval(() => void gateway.recover().catch(() => undefined), 10000).unref();
const identity = await demoIdentity(c.AUTH_ISSUER, c.RESOURCE_URI);
let ref = process.env.INVESTIGATION_SOURCE_REF;
if (!ref) {
  // Bootstrap uses the operator-held credential, never a model-supplied URL.
  // Resolve once, then pin all agent reads to the immutable commit.
  const response = await fetch(
    'https://api.github.com/repos/kashishdesai01/scoped-gateway-demo/commits/main',
    {
      redirect: 'error',
      signal: AbortSignal.timeout(12000),
      headers: {
        Authorization: `Bearer ${credential.token}`,
        Accept: 'application/vnd.github+json',
      },
    },
  );
  if (!response.ok)
    throw new Error('Set INVESTIGATION_SOURCE_REF or make the demo repository accessible.');
  const commit = (await response.json()) as { sha?: string };
  ref = commit.sha;
}
if (!ref || !/^[a-f0-9]{40}$/.test(ref)) throw new Error('A full source commit SHA is required');
const service = new InvestigationService(gateway, {
  apiKey: process.env.OPENAI_API_KEY,
  ownerId: ids.owner,
  delegationId: ids.delegation,
  connector: 'incident-repo',
  source: {
    owner: 'kashishdesai01',
    repo: 'scoped-gateway-demo',
    ref,
    files: [
      'src/payment-client.mjs',
      'src/payment-service.mjs',
      'scripts/reproduce.mjs',
      'README.md',
    ],
  },
  privateBrief: {
    owner: 'kashishdesai01',
    repo: 'scoped-gateway-demo',
    path: 'private/incident-brief.md',
    ref,
  },
  publicationRepo: 'kashishdesai01/scoped-gateway-demo',
  agentToken: () =>
    identity.token({
      sub: 'investigation-worker',
      azp: 'investigation-agent',
      realm_access: { roles: [] },
      jti: randomUUID(),
    }),
});
await service.initialize();
const app = createApp(gateway, identity, service);
const server = app.listen(3200, '127.0.0.1', () =>
  console.log(
    'Investigation workspace: http://localhost:3200 · local signed demo identity; live GitHub + OpenAI; $1 durable model cap.',
  ),
);
const stop = () => {
  clearInterval(recovery);
  server.close(() => void runtime.close());
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
