import { createPrivateKey, createHash, randomBytes } from 'node:crypto';
import { SignJWT } from 'jose';
import { mkdir, readdir, readFile, writeFile, rename, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { z } from 'zod';
import type { Args, CompositeExecutor, Session } from './switchyard-core.js';
import { GatewayError, invariant } from './errors.js';

const repo = z.string().regex(/^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/);
const sha = z.string().regex(/^[a-f0-9]{40}$/);
const integer = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const path = z
  .string()
  .min(1)
  .max(300)
  .refine(
    (v) =>
      !v.startsWith('/') &&
      !v.includes('\\') &&
      !v.split('/').some((p) => ['', '..', '.', '.git'].includes(p)) &&
      ![...v].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127),
  );
export const tools = {
  get_job_logs: z.object({ repo, job_id: integer }).strict(),
  get_repo_archive: z.object({ repo, sha }).strict(),
  get_pull_request: z.object({ repo, number: integer }).strict(),
  post_triage_report: z
    .object({
      repo,
      target: z.enum(['pull_request', 'check_run']),
      number: integer.nullable(),
      sha,
      body: z.string().min(1).max(12000),
    })
    .strict(),
  open_fix_pr: z
    .object({
      repo,
      base_sha: sha,
      base_branch: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_./-]{0,150}$/),
      title: z.string().min(1).max(200),
      body: z.string().max(12000),
      changes: z
        .array(
          z
            .object({
              path,
              content_base64: z.string().max(65536).nullable(),
              mode: z.enum(['100644', '100755']),
            })
            .strict(),
        )
        .min(1)
        .max(20),
    })
    .strict(),
};
export function argumentsFor(tool: string, value: unknown): Args {
  invariant(Object.hasOwn(tools, tool), 'unsupported_tool');
  const parsed = tools[tool as keyof typeof tools].safeParse(value);
  invariant(parsed.success, 'invalid_arguments', 400);
  const data = parsed.data;
  invariant(
    !('body' in data) || !data.body.toLowerCase().includes('<!-- switchyard:'),
    'reserved_marker',
    400,
  );
  if ('target' in data) {
    const report = data as z.infer<typeof tools.post_triage_report>;
    invariant(
      (report.target === 'pull_request') === (report.number !== null),
      'invalid_target',
      400,
    );
  }
  if ('changes' in data) {
    invariant(
      !data.base_branch.includes('..') &&
        !data.base_branch.endsWith('/') &&
        !data.base_branch.endsWith('.') &&
        !data.base_branch.endsWith('.lock'),
      'invalid_branch',
      400,
    );
    invariant(
      new Set(data.changes.map((c) => c.path)).size === data.changes.length,
      'duplicate_paths',
      400,
    );
    for (const change of data.changes)
      if (change.content_base64 !== null)
        invariant(
          Buffer.from(change.content_base64, 'base64').toString('base64') === change.content_base64,
          'invalid_base64',
          400,
        );
  }
  return data;
}

export class ArtifactStore {
  private pending = Promise.resolve();
  constructor(
    readonly root: string,
    readonly quota = 268435456,
  ) {}
  async put(session: Session, tool: string, args: Args, data: Buffer, mediaType: string) {
    let release!: () => void;
    const prior = this.pending;
    this.pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prior;
    try {
      await mkdir(this.root, { recursive: true, mode: 0o700 });
      let used = 0;
      for (const name of await readdir(this.root)) used += (await stat(join(this.root, name))).size;
      invariant(used + data.length + 4096 <= this.quota, 'artifact_quota', 507);
      const id = randomBytes(32).toString('hex');
      const digest = createHash('sha256').update(data).digest('hex');
      const metadata = {
        session_id: session.session_id,
        tool,
        args,
        sha256: digest,
        size_bytes: data.length,
        media_type: mediaType,
      };
      await writeFile(join(this.root, id + '.data'), data, { flag: 'wx', mode: 0o600 });
      await writeFile(join(this.root, id + '.pending'), JSON.stringify(metadata), {
        flag: 'wx',
        mode: 0o600,
      });
      await rename(join(this.root, id + '.pending'), join(this.root, id + '.json'));
      return { artifact_id: id, sha256: digest, size_bytes: data.length, media_type: mediaType };
    } finally {
      release();
    }
  }
  async get(id: string, session: Session) {
    invariant(/^[a-f0-9]{64}$/.test(id), 'artifact_not_found', 404);
    const metadata = JSON.parse(await readFile(join(this.root, id + '.json'), 'utf8'));
    invariant(metadata.session_id === session.session_id, 'artifact_not_found', 404);
    const data = await readFile(join(this.root, id + '.data'));
    invariant(
      data.length === metadata.size_bytes &&
        createHash('sha256').update(data).digest('hex') === metadata.sha256,
      'artifact_corrupt',
      503,
    );
    return { metadata, data };
  }
}

export interface GithubCredential {
  type: 'github-app';
  appId: string;
  installationId: number;
  owner: string;
  privateKey: string;
  botUserId: number;
  appNumericId: number;
}
export interface Rest {
  botUserId: number;
  appId: number;
  json(method: string, path: string, body?: unknown): Promise<unknown>;
  bytes(path: string, max: number): Promise<Buffer>;
}
export class GithubRest implements Rest {
  readonly botUserId: number;
  readonly appId: number;
  private token?: { value: string; expires: number };
  constructor(
    readonly credential: GithubCredential,
    readonly repository: string,
    readonly permissions: Record<string, string>,
  ) {
    invariant(repository.split('/')[0] === credential.owner, 'installation_owner_mismatch');
    this.botUserId = credential.botUserId;
    this.appId = credential.appNumericId;
  }
  async access() {
    if (this.token && this.token.expires > Date.now() + 60000) return this.token.value;
    const now = Math.floor(Date.now() / 1000);
    const jwt = await new SignJWT({ iss: this.credential.appId })
      .setProtectedHeader({ alg: 'RS256' })
      .setIssuedAt(now - 30)
      .setExpirationTime(now + 540)
      .sign(createPrivateKey(this.credential.privateKey));
    const response = await fetch(
      `https://api.github.com/app/installations/${this.credential.installationId}/access_tokens`,
      {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(12000),
        headers: {
          Authorization: 'Bearer ' + jwt,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2026-03-10',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          repositories: [this.repository.split('/')[1]],
          permissions: this.permissions,
        }),
      },
    );
    invariant(response.ok, 'github_token_unavailable', 503);
    const value = JSON.parse((await bounded(response, 32768)).toString());
    invariant(
      typeof value.token === 'string' && Number.isFinite(Date.parse(value.expires_at)),
      'github_invalid_token',
      503,
    );
    this.token = { value: value.token, expires: Date.parse(value.expires_at) };
    return value.token;
  }
  async response(method: string, path: string, body?: unknown) {
    invariant(path.startsWith(`/repos/${this.repository}/`), 'github_resource_mismatch');
    return await fetch('https://api.github.com' + path, {
      method,
      redirect: 'manual',
      signal: AbortSignal.timeout(12000),
      headers: {
        Authorization: 'Bearer ' + (await this.access()),
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2026-03-10',
        'Content-Type': 'application/json',
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  }
  async json(method: string, path: string, body?: unknown): Promise<unknown> {
    const response = await this.response(method, path, body);
    if (method === 'GET' && response.status === 404) return undefined;
    invariant(response.ok, 'github_request_failed', 502);
    return JSON.parse((await bounded(response, 4194304)).toString());
  }
  async bytes(path: string, max: number) {
    let response = await this.response('GET', path);
    if ([301, 302, 307, 308].includes(response.status)) {
      const location = new URL(response.headers.get('location') ?? '');
      invariant(
        location.protocol === 'https:' &&
          !location.username &&
          !location.password &&
          (['codeload.github.com', 'github.com'].includes(location.hostname) ||
            location.hostname.endsWith('.blob.core.windows.net')),
        'github_redirect_denied',
        502,
      );
      // Signed download URLs are consumed here, never returned or sent with credentials.
      response = await fetch(location, { redirect: 'error', signal: AbortSignal.timeout(20000) });
    }
    invariant(response.ok, 'github_download_failed', 502);
    return await bounded(response, max);
  }
}
async function bounded(response: Response, max: number) {
  invariant(response.body, 'github_empty_response', 502);
  const chunks: Buffer[] = [];
  let size = 0;
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) {
      await reader.cancel();
      throw new GatewayError('github_output_limit', 502);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}
const marker = (id: string) => `<!-- switchyard:${id} -->`;
const receipt = (kind: string, item: Record<string, unknown>) => {
  invariant(Number.isSafeInteger(item.id) && Number(item.id) > 0, 'github_invalid_receipt', 502);
  const url = item.html_url ?? item.url;
  invariant(
    typeof url === 'string' && url.startsWith('https://') && url.length < 1000,
    'github_invalid_receipt',
    502,
  );
  return { kind, id: item.id, url };
};
export class GithubComposites implements CompositeExecutor {
  constructor(
    readonly rest: (repo: string, tool: string, args: Args) => Promise<Rest>,
    readonly artifacts: ArtifactStore,
  ) {}
  async pages(api: Rest, path: string) {
    const items: Record<string, unknown>[] = [];
    for (let page = 1; page <= 20; page++) {
      const value = await api.json(
        'GET',
        path + (path.includes('?') ? '&' : '?') + `per_page=100&page=${page}`,
      );
      const chunk = Array.isArray(value)
        ? value
        : (value as { check_runs: Record<string, unknown>[] }).check_runs;
      invariant(Array.isArray(chunk), 'github_invalid_list', 502);
      items.push(...chunk);
      if (chunk.length < 100) return items;
    }
    throw new GatewayError('github_pagination_limit', 502);
  }
  async read(tool: string, args: Args, session: Session) {
    const api = await this.rest(String(args.repo), tool, args);
    const base = `/repos/${args.repo}`;
    if (tool === 'get_pull_request') return await api.json('GET', base + `/pulls/${args.number}`);
    if (tool === 'get_job_logs') {
      const job = (await api.json('GET', base + `/actions/jobs/${args.job_id}`)) as {
        run_id: number;
      };
      invariant(job?.run_id === session.run_id, 'job_run_mismatch');
      const data = await api.bytes(base + `/actions/jobs/${args.job_id}/logs`, 4194304);
      const clean = data
        .toString()
        .replace(
          /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b/g,
          '[REDACTED]',
        );
      return await this.artifacts.put(session, tool, args, Buffer.from(clean), 'text/plain');
    }
    invariant(
      tool === 'get_repo_archive' && args.sha === session.commit_sha,
      'archive_commit_mismatch',
    );
    return await this.artifacts.put(
      session,
      tool,
      args,
      await api.bytes(base + `/tarball/${args.sha}`, 67108864),
      'application/gzip',
    );
  }
  async reconcile(tool: string, args: Args, id: string, _session: Session) {
    const api = await this.rest(String(args.repo), tool, args);
    const base = `/repos/${args.repo}`;
    if (tool === 'post_triage_report') {
      const body = String(args.body) + '\n\n' + marker(id);
      if (args.target === 'pull_request') {
        const items = await this.pages(api, base + `/issues/${args.number}/comments`);
        const match = items.find(
          (i) => i.body === body && (i.user as { id?: unknown })?.id === api.botUserId,
        );
        return match ? receipt('comment', match) : undefined;
      }
      const items = await this.pages(api, base + `/commits/${args.sha}/check-runs?filter=all`);
      const match = items.find(
        (i) =>
          i.external_id === id &&
          i.head_sha === args.sha &&
          (i.app as { id?: unknown })?.id === api.appId &&
          (i.output as { summary?: unknown })?.summary === body,
      );
      return match ? receipt('check_run', match) : undefined;
    }
    const branch = 'switchyard/' + _session.session_id;
    const prs = await this.pages(
      api,
      base +
        `/pulls?state=all&head=${encodeURIComponent(String(args.repo).split('/')[0] + ':' + branch)}`,
    );
    const match = prs.find(
      (i) =>
        i.body === String(args.body) + '\n\n' + marker(id) &&
        (i.user as { id?: unknown })?.id === api.botUserId &&
        i.title === args.title &&
        (i.base as { ref?: unknown })?.ref === args.base_branch &&
        (i.head as { ref?: unknown })?.ref === branch,
    );
    if (!match) return undefined;
    const head = match.head as { sha?: string; repo?: { full_name?: string } };
    invariant(
      head.repo?.full_name?.toLowerCase() === args.repo && typeof head.sha === 'string',
      'fix_head_mismatch',
    );
    const proposed = (await api.json('GET', base + '/git/commits/' + head.sha)) as {
      tree: { sha: string };
      parents: { sha: string }[];
    };
    invariant(
      proposed?.parents?.length === 1 && proposed.parents[0]?.sha === args.base_sha,
      'fix_parent_mismatch',
    );
    const original = (await api.json('GET', base + '/git/commits/' + args.base_sha)) as {
      tree: { sha: string };
    };
    const before = (await api.json(
      'GET',
      base + '/git/trees/' + original.tree.sha + '?recursive=1',
    )) as { truncated: boolean; tree: { path: string; mode: string; type: string; sha: string }[] };
    const after = (await api.json(
      'GET',
      base + '/git/trees/' + proposed.tree.sha + '?recursive=1',
    )) as typeof before;
    invariant(before && !before.truncated && after && !after.truncated, 'fix_tree_incomplete');
    const entries = (tree: typeof before) =>
      new Map(
        tree.tree
          .filter((e) => e.type !== 'tree')
          .map((e) => [e.path, e.mode + ':' + e.type + ':' + e.sha]),
      );
    const expected = entries(before);
    for (const change of args.changes as {
      path: string;
      content_base64: string | null;
      mode: string;
    }[]) {
      if (change.content_base64 === null) expected.delete(change.path);
      else {
        const data = Buffer.from(change.content_base64, 'base64');
        const hash = createHash('sha1')
          .update(Buffer.from('blob ' + data.length + '\0'))
          .update(data)
          .digest('hex');
        expected.set(change.path, change.mode + ':blob:' + hash);
      }
    }
    const actual = entries(after);
    invariant(
      expected.size === actual.size &&
        [...expected].every(([path, value]) => actual.get(path) === value),
      'fix_tree_mismatch',
    );
    return receipt('pull_request', match);
  }
  async execute(tool: string, args: Args, id: string, session: Session, createdAt: string) {
    const found = await this.reconcile(tool, args, id, session);
    if (found !== undefined) return found;
    const api = await this.rest(String(args.repo), tool, args);
    const base = `/repos/${args.repo}`;
    const body = String(args.body) + '\n\n' + marker(id);
    if (tool === 'post_triage_report') {
      if (args.target === 'pull_request') {
        invariant(await api.json('GET', base + `/pulls/${args.number}`), 'pull_request_not_found');
        return receipt(
          'comment',
          (await api.json('POST', base + `/issues/${args.number}/comments`, { body })) as Record<
            string,
            unknown
          >,
        );
      }
      return receipt(
        'check_run',
        (await api.json('POST', base + '/check-runs', {
          name: 'SwitchYard triage',
          head_sha: args.sha,
          status: 'completed',
          conclusion: 'neutral',
          external_id: id,
          output: { title: 'CI triage (human approved)', summary: body },
        })) as Record<string, unknown>,
      );
    }
    invariant(tool === 'open_fix_pr', 'unsupported_tool');
    const head = (await api.json('GET', base + `/git/ref/heads/${args.base_branch}`)) as {
      object: { sha: string };
    };
    invariant(head?.object?.sha === args.base_sha, 'base_branch_changed');
    const commit = (await api.json('GET', base + `/git/commits/${args.base_sha}`)) as {
      tree: { sha: string };
    };
    const tree = [];
    for (const file of args.changes as {
      path: string;
      content_base64: string | null;
      mode: string;
    }[]) {
      const blob =
        file.content_base64 === null
          ? null
          : ((await api.json('POST', base + '/git/blobs', {
              content: file.content_base64,
              encoding: 'base64',
            })) as { sha: string });
      tree.push({ path: file.path, mode: file.mode, type: 'blob', sha: blob?.sha ?? null });
    }
    const built = (await api.json('POST', base + '/git/trees', {
      base_tree: commit.tree.sha,
      tree,
    })) as { sha: string };
    // Stable author/committer timestamp makes Git object identity reproducible for this action.
    const stamp = new Date(createdAt).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const person = {
      name: 'SwitchYard',
      email: 'switchyard@users.noreply.github.com',
      date: stamp,
    };
    const created = (await api.json('POST', base + '/git/commits', {
      message: String(args.title) + '\n\n' + marker(id),
      tree: built.sha,
      parents: [args.base_sha],
      author: person,
      committer: person,
    })) as { sha: string };
    const branch = 'switchyard/' + session.session_id;
    const existing = (await api.json('GET', base + '/git/ref/heads/' + branch)) as
      | { object: { sha: string } }
      | undefined;
    if (existing) invariant(existing.object.sha === created.sha, 'fix_branch_conflict');
    else
      await api.json('POST', base + '/git/refs', { ref: 'refs/heads/' + branch, sha: created.sha });
    return receipt(
      'pull_request',
      (await api.json('POST', base + '/pulls', {
        title: args.title,
        body,
        head: branch,
        base: args.base_branch,
        draft: true,
      })) as Record<string, unknown>,
    );
  }
}
