import { describe, it, expect } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { createHash, randomUUID } from 'node:crypto';
import {
  actionDigest,
  authorize,
  skillPolicy,
  SwitchyardGate,
  type Authority,
  type CompositeExecutor,
  type Envelope,
  type Session,
  ProofVerifier,
  type Operation,
} from '../src/switchyard-core.js';
import {
  GithubComposites,
  ArtifactStore,
  argumentsFor,
  type Rest,
} from '../src/switchyard-github.js';

const session: Session = {
  session_id: randomUUID(),
  worker_id: randomUUID(),
  epoch: 2,
  actor_sub: 'worker',
  requested_by: 'alice',
  skill: 'ci-triage',
  skill_version: '0.1.0',
  skill_digest: 'a'.repeat(64),
  repository: 'local/acceptance',
  ath: 'b'.repeat(64),
  run_id: 42,
  commit_sha: 'c'.repeat(40),
};
const args = {
  repo: session.repository,
  target: 'pull_request',
  number: 7,
  sha: session.commit_sha,
  body: 'Approved report',
};
const caps = {
  read: ['gateway.get_job_logs', 'gateway.get_repo_archive'],
  write: ['gateway.post_triage_report'],
};
const auth: Envelope = {
  authorization: 'Bearer opaque',
  sessionToken: 'proof',
  approvalToken: 'decision',
};

class Ledger implements Authority {
  operation: Operation = {
    state: 'approved',
    args_digest: actionDigest('post_triage_report', args),
    approver: 'bob',
    result: null,
    skill_version: session.skill_version,
    skill_digest: session.skill_digest,
    created_at: '2026-12-13T00:00:00Z',
    capabilities: caps,
  };
  dispatches = 0;
  async catalog() {
    return { capabilities: caps };
  }
  async read() {
    return { capabilities: caps };
  }
  async state() {
    return { ...this.operation };
  }
  async admit() {
    if (this.operation.state !== 'approved') return { state: this.operation.state };
    this.operation.state = 'dispatched';
    this.dispatches++;
    return { state: 'dispatch', dispatch_nonce: 'nonce' };
  }
  async finish(_id: string, _nonce: string, result?: unknown) {
    this.operation.state = result === undefined ? 'unknown' : 'completed';
    this.operation.result = result;
  }
  async reconcile(_id: string, result: unknown) {
    this.operation.state = 'completed';
    this.operation.result = result;
  }
}
function verifier() {
  return {
    session: async () => session,
    approval: async () => undefined,
  } as unknown as ProofVerifier;
}

class GithubSink implements Rest {
  botUserId = 42;
  appId = 9;
  writes = 0;
  loseResponse = false;
  comments: Record<string, unknown>[] = [];
  async json(method: string, path: string, body?: unknown): Promise<unknown> {
    if (method === 'GET' && path.includes('/comments')) return this.comments;
    if (method === 'GET' && path.endsWith('/pulls/7')) return { number: 7 };
    if (method === 'POST' && path.endsWith('/comments')) {
      this.writes++;
      const item = {
        id: this.writes,
        html_url: 'https://github.com/local/acceptance/comment/' + this.writes,
        body: (body as { body: string }).body,
        user: { id: this.botUserId },
      };
      this.comments.push(item);
      if (this.loseResponse) throw new Error('connection lost after acceptance');
      return item;
    }
    throw new Error('unexpected fixture request ' + method + ' ' + path);
  }
  async bytes() {
    return Buffer.from('fixture');
  }
}

describe('SwitchYard authority boundary', () => {
  it('isolates policy by bundle version and requires approval for writes', () => {
    expect(() =>
      authorize(session, caps, 'post_triage_report', 'write', session.repository, false),
    ).toThrow();
    expect(() =>
      authorize(session, caps, 'post_triage_report', 'write', 'other/repo', true),
    ).toThrow();
    expect(() =>
      authorize(session, caps, 'unsupported', 'read', session.repository, false),
    ).toThrow();
    expect(() =>
      authorize(session, caps, 'post_triage_report', 'write', session.repository, true),
    ).not.toThrow();
    expect(skillPolicy(session, caps).policy).not.toBe(
      skillPolicy({ ...session, skill_version: '0.2.0' }, caps).policy,
    );
  });
  it('dispatches once across independent duplicate callers', async () => {
    const ledger = new Ledger();
    let writes = 0;
    const executor = {
      execute: async () => {
        writes++;
        return { id: 1 };
      },
      read: async () => null,
      reconcile: async () => undefined,
    } as CompositeExecutor;
    const gate = new SwitchyardGate(ledger, executor, verifier());
    const id = randomUUID();
    await Promise.allSettled(
      Array.from({ length: 12 }, () => gate.call(auth, 'post_triage_report', args, id)),
    );
    expect(writes).toBe(1);
    expect(ledger.dispatches).toBe(1);
  });
  it('reconciles a lost create response without creating another comment', async () => {
    const ledger = new Ledger();
    const sink = new GithubSink();
    sink.loseResponse = true;
    const directory = await mkdtemp(join(tmpdir(), 'switchyard-'));
    try {
      const executor = new GithubComposites(async () => sink, new ArtifactStore(directory));
      const gate = new SwitchyardGate(ledger, executor, verifier());
      const id = randomUUID();
      await expect(gate.call(auth, 'post_triage_report', args, id)).rejects.toThrow(
        'operation_unknown',
      );
      expect(ledger.operation.state).toBe('unknown');
      await expect(
        gate.call({ ...auth, approvalToken: undefined }, 'post_triage_report', args, id),
      ).resolves.toMatchObject({ id: 1 });
      expect(sink.writes).toBe(1);
      expect(ledger.operation.state).toBe('completed');
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
  it('does not trust a forged marker from another publisher', async () => {
    const sink = new GithubSink();
    const id = randomUUID();
    sink.comments = [
      { id: 5, body: args.body + '\n\n<!-- switchyard:' + id + ' -->', user: { id: 666 } },
    ];
    const directory = await mkdtemp(join(tmpdir(), 'switchyard-'));
    try {
      const executor = new GithubComposites(async () => sink, new ArtifactStore(directory));
      expect(await executor.reconcile('post_triage_report', args, id, session)).toBeUndefined();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
  it('leaves an unobserved unknown action blocked', async () => {
    const ledger = new Ledger();
    ledger.operation.state = 'unknown';
    let writes = 0;
    const executor = {
      execute: async () => {
        writes++;
      },
      read: async () => null,
      reconcile: async () => undefined,
    } as CompositeExecutor;
    await expect(
      new SwitchyardGate(ledger, executor, verifier()).call(
        auth,
        'post_triage_report',
        args,
        randomUUID(),
      ),
    ).rejects.toThrow('operation_unknown');
    expect(writes).toBe(0);
  });
  it('rejects option/path/marker and argument tampering', () => {
    expect(() => argumentsFor('post_triage_report', { ...args, evil: true })).toThrow();
    expect(() =>
      argumentsFor('post_triage_report', { ...args, body: '<!-- switchyard:forged -->' }),
    ).toThrow();
    expect(actionDigest('post_triage_report', args)).not.toBe(
      actionDigest('post_triage_report', { ...args, body: 'swapped' }),
    );
  });
  it('keeps artifacts session-bound and integrity checked', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'switchyard-'));
    try {
      const store = new ArtifactStore(directory, 20000);
      const artifact = await store.put(
        session,
        'get_job_logs',
        { repo: session.repository, job_id: 7 },
        Buffer.from('logs'),
        'text/plain',
      );
      expect((await store.get(artifact.artifact_id, session)).data.toString()).toBe('logs');
      await expect(
        store.get(artifact.artifact_id, { ...session, session_id: randomUUID() }),
      ).rejects.toThrow();
      await expect(store.get('../escape', session)).rejects.toThrow();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

class FixSink implements Rest {
  botUserId = 42;
  appId = 9;
  writes = 0;
  headSha = 'd'.repeat(40);
  patchSha = 'e'.repeat(40);
  tampered = false;
  async bytes() {
    return Buffer.alloc(0);
  }
  async json(method: string, path: string, body?: unknown): Promise<unknown> {
    const tree = [{ path: 'file.py', type: 'blob', mode: '100644', sha: this.patchSha }];
    if (method === 'GET' && path.includes('/pulls?'))
      return [
        {
          id: 7,
          html_url: 'https://github.com/local/acceptance/pull/7',
          title: 'fix',
          body: 'review\n\n<!-- switchyard:' + fixId + ' -->',
          user: { id: 42 },
          base: { ref: 'main' },
          head: {
            ref: 'switchyard/' + session.session_id,
            sha: this.headSha,
            repo: { full_name: session.repository },
          },
        },
      ];
    if (method === 'GET' && path.includes('/git/commits/'))
      return path.endsWith(this.headSha)
        ? { tree: { sha: 'after' }, parents: [{ sha: session.commit_sha }] }
        : { tree: { sha: 'before' } };
    if (method === 'GET' && path.includes('/git/trees/'))
      return {
        truncated: false,
        tree: path.includes('/after?')
          ? [
              ...tree,
              ...(this.tampered
                ? [{ path: 'backdoor.py', type: 'blob', mode: '100644', sha: 'f'.repeat(40) }]
                : []),
            ]
          : [],
      };
    if (method !== 'GET') this.writes++;
    throw new Error('unexpected Git Data request ' + method + ' ' + path + JSON.stringify(body));
  }
}
const fixId = randomUUID();
it('reconciles only the exact approved Git tree and base parent', async () => {
  const sink = new FixSink();
  const content = Buffer.from('fixed\n');
  sink.patchSha = createHash('sha1')
    .update(Buffer.from('blob ' + content.length + '\0'))
    .update(content)
    .digest('hex');
  const directory = await mkdtemp(join(tmpdir(), 'switchyard-fix-'));
  const fixArgs = {
    repo: session.repository,
    base_sha: session.commit_sha,
    base_branch: 'main',
    title: 'fix',
    body: 'review',
    changes: [{ path: 'file.py', content_base64: content.toString('base64'), mode: '100644' }],
  };
  try {
    const executor = new GithubComposites(async () => sink, new ArtifactStore(directory));
    expect(await executor.reconcile('open_fix_pr', fixArgs, fixId, session)).toMatchObject({
      id: 7,
    });
    sink.tampered = true;
    await expect(executor.reconcile('open_fix_pr', fixArgs, fixId, session)).rejects.toThrow(
      'fix_tree_mismatch',
    );
    expect(sink.writes).toBe(0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

it('verifies actual signed workload and approval proofs with audience and token binding', async () => {
  const oidc = await generateKeyPair('RS256');
  const control = await generateKeyPair('EdDSA');
  const key = { ...(await exportJWK(oidc.publicKey)), kid: 'oidc', alg: 'RS256' };
  const server = createServer((_req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ keys: [key] }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const address = server.address() as AddressInfo;
    const issuer = 'http://127.0.0.1:' + address.port;
    const audience = 'https://gateway.test/switchyard/mcp';
    const access = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'oidc' })
      .setSubject('worker')
      .setIssuer(issuer)
      .setAudience(audience)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(oidc.privateKey);
    const pub = { ...(await exportJWK(control.publicKey)), kid: 'approval-v1', alg: 'EdDSA' };
    const check = new ProofVerifier(issuer, audience, issuer + '/keys', { keys: [pub] });
    const proof = async (ath: string) =>
      new SignJWT({ ...session, ath })
        .setProtectedHeader({ alg: 'EdDSA', kid: 'approval-v1', typ: 'switchyard-session+jwt' })
        .setIssuer('switchyard-control')
        .setAudience('switchyard-gateway')
        .setIssuedAt()
        .setExpirationTime('5m')
        .sign(control.privateKey);
    const signed = {
      authorization: 'Bearer ' + access,
      sessionToken: await proof(createHash('sha256').update(access).digest('hex')),
    };
    expect((await check.session(signed)).session_id).toBe(session.session_id);
    await expect(
      check.session({ ...signed, sessionToken: await proof('f'.repeat(64)) }),
    ).rejects.toThrow('invalid_session_token');
    const id = randomUUID();
    const approval = await new SignJWT({
      operation_id: id,
      session_id: session.session_id,
      action_digest: actionDigest('post_triage_report', args),
      approver: 'bob',
    })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'approval-v1', typ: 'switchyard-approval+jwt' })
      .setIssuer('switchyard-control')
      .setAudience('switchyard-gateway')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(control.privateKey);
    await expect(
      check.approval(
        { ...signed, approvalToken: approval },
        session,
        id,
        'post_triage_report',
        args,
      ),
    ).resolves.toBeUndefined();
    await expect(
      check.approval({ ...signed, approvalToken: approval }, session, id, 'post_triage_report', {
        ...args,
        body: 'tampered',
      }),
    ).rejects.toThrow('invalid_approval');
    await expect(check.session({ ...signed, sessionToken: approval })).rejects.toThrow(
      'invalid_session_token',
    );
  } finally {
    await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
  }
});

it('creates a draft through Git Data API with approved bytes, base and deterministic branch', async () => {
  const posts: { path: string; body: unknown }[] = [];
  let changed = false;
  const api: Rest = {
    botUserId: 42,
    appId: 9,
    bytes: async () => Buffer.alloc(0),
    json: async (method, path, body) => {
      if (method === 'GET' && path.includes('/pulls?')) return [];
      if (method === 'GET' && path.endsWith('/git/ref/heads/main'))
        return { object: { sha: changed ? 'f'.repeat(40) : session.commit_sha } };
      if (method === 'GET' && path.includes('/git/commits/')) return { tree: { sha: 'base-tree' } };
      if (method === 'GET' && path.includes('/git/ref/heads/switchyard/')) return undefined;
      if (method === 'POST') {
        posts.push({ path, body });
        if (path.endsWith('/blobs')) return { sha: 'blob-sha' };
        if (path.endsWith('/trees')) return { sha: 'tree-sha' };
        if (path.endsWith('/commits')) return { sha: 'commit-sha' };
        if (path.endsWith('/refs')) return {};
        if (path.endsWith('/pulls'))
          return { id: 11, html_url: 'https://github.com/local/acceptance/pull/11' };
      }
      throw new Error('unexpected request ' + method + ' ' + path);
    },
  };
  const directory = await mkdtemp(join(tmpdir(), 'switchyard-create-'));
  try {
    const executor = new GithubComposites(async () => api, new ArtifactStore(directory));
    const fix = {
      repo: session.repository,
      base_sha: session.commit_sha,
      base_branch: 'main',
      title: 'Fix failure',
      body: 'approved',
      changes: [
        { path: 'src/file.py', mode: '100755', content_base64: 'Zml4ZWQ=' },
        { path: 'old.py', mode: '100644', content_base64: null },
      ],
    };
    expect(
      await executor.execute('open_fix_pr', fix, fixId, session, '2026-12-13T01:02:03Z'),
    ).toMatchObject({ id: 11 });
    expect(posts.map((p) => p.path.split('/').pop())).toEqual([
      'blobs',
      'trees',
      'commits',
      'refs',
      'pulls',
    ]);
    expect(posts[0]?.body).toEqual({ content: 'Zml4ZWQ=', encoding: 'base64' });
    expect(posts[1]?.body).toEqual({
      base_tree: 'base-tree',
      tree: [
        { path: 'src/file.py', mode: '100755', type: 'blob', sha: 'blob-sha' },
        { path: 'old.py', mode: '100644', type: 'blob', sha: null },
      ],
    });
    expect(posts[3]?.body).toEqual({
      ref: 'refs/heads/switchyard/' + session.session_id,
      sha: 'commit-sha',
    });
    expect(posts[4]?.body).toMatchObject({
      draft: true,
      base: 'main',
      head: 'switchyard/' + session.session_id,
    });
    changed = true;
    posts.length = 0;
    await expect(
      executor.execute('open_fix_pr', fix, fixId, session, '2026-12-13T01:02:03Z'),
    ).rejects.toThrow('base_branch_changed');
    expect(posts).toHaveLength(0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
