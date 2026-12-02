import type { Express, Request } from 'express';
import type { Database } from './db.js';
import type { Config } from './config.js';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import type { JSONWebKeySet } from 'jose';
import { z } from 'zod';
import { AuthorityHttp } from './switchyard-authority.js';
import { ProofVerifier, SwitchyardGate, type Envelope } from './switchyard-core.js';
import {
  ArtifactStore,
  GithubComposites,
  GithubRest,
  argumentsFor,
  tools,
  type GithubCredential,
} from './switchyard-github.js';
import { sdkSchema } from './schema-adapter.js';
import { unseal } from './crypto.js';
import { GatewayError, invariant } from './errors.js';

const credentialSchema = z
  .object({
    type: z.literal('github-app'),
    appId: z.string().regex(/^\d+$/),
    appNumericId: z.number().int().positive(),
    installationId: z.number().int().positive(),
    owner: z.string().regex(/^[a-z0-9-]+$/),
    privateKey: z.string().min(100).max(20000),
    botUserId: z.number().int().positive(),
  })
  .strict();
const permissions = (tool: string, args?: Record<string, unknown>): Record<string, string> => {
  const map: Record<string, Record<string, string>> = {
    get_job_logs: { actions: 'read' },
    get_repo_archive: { contents: 'read' },
    get_pull_request: { pull_requests: 'read' },
    post_triage_report:
      args?.target === 'check_run' ? { checks: 'write' } : { pull_requests: 'write' },
    open_fix_pr: { contents: 'write', pull_requests: 'write' },
  };
  return { ...map[tool], metadata: 'read' };
};
function envelope(req: Request): Envelope {
  return {
    authorization: req.get('authorization') ?? '',
    sessionToken: req.get('x-switchyard-session') ?? '',
    approvalToken: req.get('x-switchyard-approval'),
  };
}
export function mountSwitchyard(app: Express, db: Database, c: Config) {
  const base = process.env.SWITCHYARD_AUTHORITY_URL;
  if (!base) return;
  const audience = process.env.SWITCHYARD_RESOURCE_URI ?? '';
  const secret = process.env.SWITCHYARD_INTERNAL_SECRET ?? '';
  const connectorId = process.env.SWITCHYARD_GITHUB_CONNECTOR_ID;
  for (const endpoint of [base, audience]) {
    const url = new URL(endpoint);
    invariant(
      !url.username &&
        !url.password &&
        !url.search &&
        !url.hash &&
        (c.MODE === 'local'
          ? ['http:', 'https:'].includes(url.protocol)
          : url.protocol === 'https:'),
      'invalid_switchyard_endpoint',
    );
  }
  invariant(/^[a-f0-9]{64}$/.test(secret), 'invalid_authority_secret');
  invariant(audience !== c.RESOURCE_URI, 'switchyard_audience_must_be_separate');
  const keys = JSON.parse(process.env.SWITCHYARD_APPROVAL_JWKS ?? 'null') as JSONWebKeySet;
  invariant(keys?.keys?.length > 0, 'approval_keys_required');
  const verifier = new ProofVerifier(c.AUTH_ISSUER, audience, c.AUTH_JWKS_URL, keys);
  const authority = new AuthorityHttp(base, secret);
  const artifacts = new ArtifactStore(process.env.SWITCHYARD_ARTIFACT_ROOT ?? '/data/switchyard');
  const executor = new GithubComposites(async (repository, tool, args) => {
    invariant(connectorId, 'github_connector_not_provisioned', 503);
    const row = (
      await db.pool.query<{ credential: string }>(
        'SELECT credential FROM connectors WHERE id=$1 AND enabled=true',
        [connectorId],
      )
    ).rows[0];
    invariant(row, 'github_connector_unavailable', 503);
    const value = credentialSchema.parse(
      unseal(c.masterKey, row.credential, `connector:${connectorId}`),
    ) as GithubCredential;
    // Ask only for the repository and permissions needed by the composite.
    const needed = permissions(tool, args);
    if (
      tool === 'open_fix_pr' &&
      (args.changes as { path: string }[]).some((c) => c.path.startsWith('.github/workflows/'))
    )
      needed.workflows = 'write';
    return new GithubRest(value, repository, needed);
  }, artifacts);
  const gate = new SwitchyardGate(authority, executor, verifier);
  app.post('/switchyard/mcp', async (req, res, next) => {
    let server: McpServer | undefined;
    try {
      const auth = envelope(req);
      await verifier.session(auth);
      const catalog = await authority.catalog(auth);
      server = new McpServer(
        { name: 'switchyard-gateway', version: '0.1.0' },
        { supportedProtocolVersions: ['2026-07-28'] },
      );
      for (const [name, schema] of Object.entries(tools)) {
        const write = ['post_triage_report', 'open_fix_pr'].includes(name);
        if (!catalog.capabilities[write ? 'write' : 'read']?.includes('gateway.' + name)) continue;
        const callSchema = write
          ? z.object({ operation_id: z.uuid(), args: schema }).strict()
          : schema;
        server.registerTool(
          'gateway__' + name,
          {
            description: 'Session-scoped ' + name + '; writes require an exact-action approval.',
            inputSchema: sdkSchema(callSchema),
          },
          async (raw: unknown) => {
            try {
              const value = callSchema.parse(raw) as Record<string, unknown>;
              const args = argumentsFor(name, write ? value.args : value);
              const result = await gate.call(
                auth,
                name,
                args,
                write ? String(value.operation_id) : undefined,
              );
              return { content: [{ type: 'text' as const, text: JSON.stringify(result) }] };
            } catch (error) {
              return {
                isError: true,
                content: [
                  {
                    type: 'text' as const,
                    text: error instanceof GatewayError ? error.code : 'gateway_unavailable',
                  },
                ],
              };
            }
          },
        );
      }
      const instance = server;
      const handler = createMcpHandler(() => instance, {
        legacy: 'reject',
        maxRequestBodySize: 65536,
      });
      try {
        await toNodeHandler(handler)(req, res, req.body);
      } finally {
        await handler.close();
      }
    } catch (error) {
      await server?.close().catch(() => undefined);
      next(error);
    }
  });
  app.get('/switchyard/artifacts/:id', async (req, res, next) => {
    try {
      const auth = envelope(req);
      const session = await verifier.session(auth);
      const { metadata, data } = await artifacts.get(String(req.params.id), session);
      await authority.read(auth, metadata.tool, metadata.args);
      res.type(metadata.media_type).set('X-Content-SHA256', metadata.sha256).send(data);
    } catch (error) {
      next(error);
    }
  });
}
