// Read-only provider preflight. Credentials stay in memory and are never logged.
import { execFileSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { config } from '../src/config.js';
import { seal } from '../src/crypto.js';
import { McpUpstream, definitionHash, type Connector } from '../src/upstream.js';

const repo = process.argv[2];
if (!repo || !/^[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+$/.test(repo))
  throw new Error('Usage: npm run live:check -- owner/repository (read-only)');
const token =
  process.env.GITHUB_TOKEN ??
  execFileSync('gh', ['auth', 'token'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
const c = config({
  MODE: 'local',
  DATABASE_URL: 'postgresql://gateway_runtime@localhost/gateway_unused',
  AUTH_ISSUER: 'http://localhost/unused',
  AUTH_JWKS_URL: 'http://localhost/unused',
  RESOURCE_URI: 'http://localhost/mcp',
  CREDENTIAL_MASTER_KEY: randomBytes(32).toString('hex'),
  AUDIT_HMAC_KEY: randomBytes(32).toString('hex'),
});
const id = randomUUID();
const connector: Connector = {
  id,
  owner_id: randomUUID(),
  name: 'live-check',
  kind: 'github',
  endpoint: 'https://api.githubcopilot.com/mcp/',
  credential: seal(c.masterKey, { token }, `connector:${id}`),
  enabled: true,
};
const upstream = new McpUpstream(c);
for (const name of ['list_issues', 'get_file_contents', 'create_issue']) {
  const definition = await upstream.definition(connector, name);
  console.log(
    JSON.stringify({ tool: name, upstreamTool: definition.name, hash: definitionHash(definition) }),
  );
}
const [owner, repository] = repo.split('/');
const result = await upstream.call(connector, 'list_issues', { owner, repo: repository });
if (result && typeof result === 'object' && 'isError' in result && result.isError)
  throw new Error('GitHub read failed');
console.log(
  JSON.stringify({
    repo,
    readSucceeded: true,
    writesAttempted: 0,
    scope: 'Live upstream preflight; not gateway authorization or OIDC validation',
  }),
);
