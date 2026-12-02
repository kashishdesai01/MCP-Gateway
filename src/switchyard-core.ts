import { createHash, timingSafeEqual } from 'node:crypto';
import { createLocalJWKSet, createRemoteJWKSet, jwtVerify, type JSONWebKeySet } from 'jose';
import { isAuthorized, validate, type Schema } from '@cedar-policy/cedar-wasm/nodejs';
import { z } from 'zod';
import { canonical } from './crypto.js';
import { GatewayError, invariant } from './errors.js';

const uuid = z.uuid();
export const sessionSchema = z.object({
  session_id: uuid,
  epoch: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  worker_id: uuid,
  actor_sub: z.string().min(1).max(255),
  requested_by: z.string().min(1).max(255),
  run_id: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  commit_sha: z.string().regex(/^[a-f0-9]{40}$/),
  repository: z.string().regex(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/),
  skill: z.enum(['ci-triage', 'flaky-check']),
  skill_version: z.string().regex(/^\d+\.\d+\.\d+$/),
  skill_digest: z.string().regex(/^[a-f0-9]{64}$/),
  ath: z.string().regex(/^[a-f0-9]{64}$/),
});
export type Session = z.infer<typeof sessionSchema>;
export type Envelope = {
  authorization: string;
  sessionToken: string;
  approvalToken?: string | undefined;
};
export type Args = Record<string, unknown>;
export type Operation = {
  state: string;
  args_digest: string;
  approver: string;
  result: unknown;
  skill_version: string;
  skill_digest: string;
  created_at: string;
  capabilities: Record<string, string[]>;
};
export interface Authority {
  catalog(auth: Envelope): Promise<{ capabilities: Record<string, string[]> }>;
  read(auth: Envelope, tool: string, args: Args): Promise<unknown>;
  state(auth: Envelope, operationId: string, tool: string, args: Args): Promise<Operation>;
  admit(
    auth: Envelope,
    operationId: string,
    tool: string,
    args: Args,
  ): Promise<{ state: string; result?: unknown; dispatch_nonce?: string }>;
  finish(operationId: string, nonce: string, result?: unknown): Promise<void>;
  reconcile(operationId: string, result: unknown): Promise<void>;
}
export interface CompositeExecutor {
  read(tool: string, args: Args, session: Session): Promise<unknown>;
  execute(
    tool: string,
    args: Args,
    operationId: string,
    session: Session,
    createdAt: string,
  ): Promise<unknown>;
  reconcile(
    tool: string,
    args: Args,
    operationId: string,
    session: Session,
  ): Promise<unknown | undefined>;
}

const cedarSchema: Schema = {
  Sy: {
    entityTypes: {
      Session: { shape: { type: 'Record', attributes: {} } },
      Tool: { shape: { type: 'Record', attributes: { effect: { type: 'String' } } } },
    },
    actions: {
      call: {
        appliesTo: {
          principalTypes: ['Session'],
          resourceTypes: ['Tool'],
          context: {
            type: 'Record',
            attributes: {
              repository: { type: 'String' },
              grantedRepository: { type: 'String' },
              approvalValid: { type: 'Boolean' },
            },
          },
        },
      },
    },
  },
};

export function skillPolicy(session: Session, caps: Record<string, string[]>) {
  const principal = `${session.skill}@${session.skill_version}#${session.skill_digest}`;
  const tools = [...(caps.read ?? []), ...(caps.write ?? [])].filter((t) =>
    t.startsWith('gateway.'),
  );
  const list = tools.map((t) => `Sy::Tool::${JSON.stringify(t.slice(8))}`).join(',');
  const policy = `permit(principal == Sy::Session::${JSON.stringify(principal)}, action == Sy::Action::"call", resource)
when { [${list}].contains(resource) && context.repository == context.grantedRepository &&
(resource.effect != "write" || context.approvalValid) };`;
  const validation = validate({ schema: cedarSchema, policies: { staticPolicies: policy } });
  invariant(
    validation.type === 'success' && !validation.validationErrors.length,
    'invalid_skill_policy',
  );
  return { principal, policy };
}
export function authorize(
  session: Session,
  caps: Record<string, string[]>,
  tool: string,
  effect: string,
  repo: string,
  approvalValid: boolean,
) {
  const { principal: id, policy } = skillPolicy(session, caps);
  const principal = { type: 'Sy::Session', id };
  const resource = { type: 'Sy::Tool', id: tool };
  const result = isAuthorized({
    principal,
    action: { type: 'Sy::Action', id: 'call' },
    resource,
    context: { repository: repo, grantedRepository: session.repository, approvalValid },
    schema: cedarSchema,
    validateRequest: true,
    policies: { staticPolicies: policy },
    entities: [
      { uid: principal, attrs: {}, parents: [] },
      { uid: resource, attrs: { effect }, parents: [] },
    ],
  });
  invariant(
    result.type === 'success' &&
      !result.response.diagnostics.errors.length &&
      result.response.decision === 'allow',
    'skill_policy_denied',
  );
}
export const actionDigest = (tool: string, args: Args) =>
  createHash('sha256').update(canonical({ tool, args })).digest('hex');

export class ProofVerifier {
  readonly local: ReturnType<typeof createLocalJWKSet>;
  readonly oidc: ReturnType<typeof createRemoteJWKSet>;
  constructor(
    readonly issuer: string,
    readonly audience: string,
    jwksUrl: string,
    keys: JSONWebKeySet,
  ) {
    this.local = createLocalJWKSet(keys);
    this.oidc = createRemoteJWKSet(new URL(jwksUrl), {
      timeoutDuration: 5000,
      cooldownDuration: 10000,
    });
  }
  async session(auth: Envelope): Promise<Session> {
    invariant(
      auth.authorization.startsWith('Bearer ') &&
        auth.authorization.length < 17000 &&
        auth.sessionToken.length < 8192,
      'invalid_session_token',
      401,
    );
    try {
      const access = auth.authorization.slice(7);
      const identity = await jwtVerify(access, this.oidc, {
        issuer: this.issuer,
        audience: this.audience,
        algorithms: ['RS256', 'ES256'],
        requiredClaims: ['exp', 'iat', 'iss', 'sub'],
        maxTokenAge: '5m',
      });
      const proof = await jwtVerify(auth.sessionToken, this.local, {
        issuer: 'switchyard-control',
        audience: 'switchyard-gateway',
        algorithms: ['EdDSA'],
        typ: 'switchyard-session+jwt',
        requiredClaims: ['exp', 'iat'],
        maxTokenAge: '5m',
      });
      const session = sessionSchema.parse(proof.payload);
      invariant(
        proof.payload.exp! - proof.payload.iat! <= 300 &&
          identity.payload.exp! - identity.payload.iat! <= 300,
        'excessive_token_lifetime',
        401,
      );
      const actual = createHash('sha256').update(access).digest();
      invariant(
        session.actor_sub === identity.payload.sub &&
          timingSafeEqual(Buffer.from(session.ath, 'hex'), actual),
        'session_token_binding_invalid',
        401,
      );
      return session;
    } catch {
      throw new GatewayError('invalid_session_token', 401);
    }
  }
  async approval(auth: Envelope, session: Session, id: string, tool: string, args: Args) {
    try {
      const { payload } = await jwtVerify(auth.approvalToken ?? '', this.local, {
        issuer: 'switchyard-control',
        audience: 'switchyard-gateway',
        algorithms: ['EdDSA'],
        typ: 'switchyard-approval+jwt',
        requiredClaims: ['exp', 'iat'],
        maxTokenAge: '5m',
      });
      invariant(
        payload.exp! - payload.iat! <= 300 &&
          payload.operation_id === id &&
          payload.session_id === session.session_id &&
          payload.action_digest === actionDigest(tool, args) &&
          typeof payload.approver === 'string' &&
          payload.approver !== session.requested_by,
        'approval_binding_invalid',
      );
    } catch {
      throw new GatewayError('invalid_approval', 403);
    }
  }
}

export class SwitchyardGate {
  constructor(
    readonly authority: Authority,
    readonly executor: CompositeExecutor,
    readonly verifier: ProofVerifier,
  ) {}
  async call(auth: Envelope, tool: string, args: Args, id?: string) {
    const session = await this.verifier.session(auth);
    if (['get_job_logs', 'get_repo_archive', 'get_pull_request'].includes(tool)) {
      const info = (await this.authority.read(auth, tool, args)) as {
        capabilities: Record<string, string[]>;
      };
      authorize(session, info.capabilities, tool, 'read', String(args.repo), false);
      return await this.executor.read(tool, args, session);
    }
    invariant(
      ['post_triage_report', 'open_fix_pr'].includes(tool) && uuid.safeParse(id).success,
      'unsupported_tool',
    );
    const operation = await this.authority.state(auth, id!, tool, args);
    invariant(
      operation.args_digest === actionDigest(tool, args) &&
        operation.skill_version === session.skill_version &&
        operation.skill_digest === session.skill_digest,
      'operation_binding_mismatch',
    );
    if (operation.state === 'approved')
      await this.verifier.approval(auth, session, id!, tool, args);
    authorize(
      session,
      operation.capabilities,
      tool,
      'write',
      String(args.repo),
      ['approved', 'dispatched', 'unknown', 'completed'].includes(operation.state),
    );
    if (operation.state === 'completed') return operation.result;
    if (['dispatched', 'unknown'].includes(operation.state)) {
      const observed = await this.executor.reconcile(tool, args, id!, session);
      if (observed !== undefined) {
        await this.authority.reconcile(id!, observed);
        return observed;
      }
      throw new GatewayError('operation_unknown', 409);
    }
    const admitted = await this.authority.admit(auth, id!, tool, args);
    if (admitted.state === 'completed') return admitted.result;
    invariant(admitted.state === 'dispatch' && admitted.dispatch_nonce, 'operation_unknown', 409);
    try {
      const result = await this.executor.execute(tool, args, id!, session, operation.created_at);
      await this.authority.finish(id!, admitted.dispatch_nonce, result);
      return result;
    } catch {
      await this.authority.finish(id!, admitted.dispatch_nonce).catch(() => undefined);
      throw new GatewayError('operation_unknown', 409);
    }
  }
}
