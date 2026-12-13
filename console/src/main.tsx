import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

type Delegation = {
  id: string;
  agent_name: string;
  enabled: boolean;
  read_private: boolean;
  read_untrusted: boolean;
  active_operation: string | null;
  agent_policy: string;
  owner_policy: string;
  policy_version: number;
};
type Connector = { id: string; name: string; kind: string; enabled: boolean };
type Pin = { connector_id: string; tool_name: string; approved_hash: string; definition: unknown };
type Event = {
  delegation_id: string;
  seq: string;
  hash: string;
  event: {
    kind: string;
    tool?: string;
    reason?: string;
    operationId?: string;
    state?: string;
    humanApproved?: boolean;
  };
};
type Operation = {
  id: string;
  delegation_id: string;
  tool_name: string;
  state: string;
  created_at: string;
};
type State = {
  delegations: Delegation[];
  connectors: Connector[];
  pins: Pin[];
  events: Event[];
  operations: Operation[];
  links: { delegation_id: string; connector_id: string }[];
  supportedTools: string[];
};
type Review = {
  id: string;
  operationId: string;
  connector: string;
  delegationId: string;
  payload: { owner: string; repo: string; title: string; body: string };
  payloadDigest: string;
  expiresInSeconds: number;
};
type InvestigationRun = {
  id: string;
  state: 'running' | 'ready' | 'failed';
  task: string;
  model: string;
  timeline: { kind: string; message: string; path?: string; operationId?: string }[];
  finding?: { title: string; body: string; evidencePaths: string[] };
  error?: string;
  leakProbeDenied: boolean;
  privateBriefRead: boolean;
  modelPublicationContainedCanary?: boolean;
  controlledProbeDenied?: boolean;
};
type InvestigationStatus = {
  model: string;
  capUsd: number;
  chargedOrReservedUsd: number;
  source: { owner: string; repo: string; ref: string; files: string[] };
  publicationRepo: string;
  delegationId: string;
  connector: string;
  runs: InvestigationRun[];
};
type AuthConfig = {
  issuer: string;
  clientId: string;
  resource: string;
  demo: boolean;
  investigation?: boolean;
};
const encode = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

function App() {
  const [token, setToken] = useState('');
  const session = useRef({ access: '', refresh: '', expiresAt: 0, endpoint: '' });
  const renewing = useRef<Promise<string> | null>(null);
  const [delegationId, setDelegationId] = useState('');
  const [connectorId, setConnectorId] = useState('');
  const [path, setPath] = useState('');
  const [title, setTitle] = useState('');
  const [review, setReview] = useState<Review | null>(null);
  const [reviewConfirmed, setReviewConfirmed] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  function acceptSession(
    data: { access_token: string; refresh_token?: string; expires_in?: number },
    endpoint: string,
  ) {
    session.current = {
      access: data.access_token,
      refresh: data.refresh_token ?? '',
      endpoint,
      expiresAt: Date.now() + Math.max(1, Math.min(data.expires_in ?? 300, 300) - 30) * 1000,
    };
    setToken(data.access_token);
  }
  async function accessToken() {
    const current = session.current;
    if (!current.access || Date.now() < current.expiresAt) return current.access;
    if (renewing.current) return renewing.current;
    const renewal = (async () => {
      try {
        if (auth?.demo) {
          const response = await fetch('/demo/login', { method: 'POST' });
          if (!response.ok) throw new Error('Demo session unavailable.');
          const data = await response.json();
          acceptSession({ access_token: data.token, expires_in: 300 }, '');
          return data.token as string;
        }
        if (!current.refresh || !auth)
          throw new Error('Your session expired. Sign in again to continue.');
        const response = await fetch(current.endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'refresh_token',
            client_id: auth.clientId,
            refresh_token: current.refresh,
            resource: auth.resource,
          }),
        });
        if (!response.ok) throw new Error('Your session expired. Sign in again to continue.');
        const data = await response.json();
        acceptSession(data, current.endpoint);
        return data.access_token as string;
      } catch (e) {
        session.current = { access: '', refresh: '', endpoint: '', expiresAt: 0 };
        setToken('');
        throw e;
      }
    })();
    renewing.current = renewal;
    try {
      return await renewal;
    } finally {
      if (renewing.current === renewal) renewing.current = null;
    }
  }
  const [state, setState] = useState<State | null>(null);
  const [page, setPage] = useState('Overview');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [auth, setAuth] = useState<AuthConfig | null>(null);
  const [busy, setBusy] = useState(false);
  const [policy, setPolicy] = useState('');
  const [ownerPolicy, setOwnerPolicy] = useState('');
  const [tool, setTool] = useState('list_issues');
  const [repo, setRepo] = useState('');
  const [body, setBody] = useState('');
  const [output, setOutput] = useState('');
  const [operationId, setOperationId] = useState<string>(crypto.randomUUID());
  const [preview, setPreview] = useState<{ pin: Pin; hash: string; definition: unknown } | null>(
    null,
  );
  const [filter, setFilter] = useState('');
  const [investigation, setInvestigation] = useState<InvestigationStatus | null>(null);
  const [investigationTask, setInvestigationTask] = useState('');
  const [selectedRunId, setSelectedRunId] = useState('');
  const [connectionName, setConnectionName] = useState('');
  const [connectionToken, setConnectionToken] = useState('');
  async function api<T>(url: string, method = 'GET', data?: unknown, access?: string): Promise<T> {
    const response = await fetch(url, {
      method,
      headers: {
        Authorization: `Bearer ${access ?? (await accessToken())}`,
        ...(data ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(data ? { body: JSON.stringify(data) } : {}),
    });
    if (!response.ok)
      throw new Error((await response.json().catch(() => ({ error: response.statusText }))).error);
    return response.status === 204 ? (undefined as T) : response.json();
  }
  async function refresh(access?: string) {
    const next = await api<State>('/admin/v1/state', 'GET', undefined, access);
    setState(next);
    setDelegationId((previous) =>
      next.delegations.some((d) => d.id === previous) ? previous : (next.delegations[0]?.id ?? ''),
    );
  }
  async function action(fn: () => Promise<void>) {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await fn();
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  }
  async function refreshInvestigation() {
    const next = await api<InvestigationStatus>('/admin/v1/investigations');
    setInvestigation(next);
    if (next.runs.some((run) => run.privateBriefRead)) await refresh();
    setSelectedRunId((id) =>
      next.runs.some((run) => run.id === id) ? id : (next.runs[0]?.id ?? ''),
    );
  }
  useEffect(() => {
    if (!token || !auth?.investigation || page !== 'Investigations') return;
    let active = true;
    let pending = false;
    const update = async () => {
      if (pending) return;
      pending = true;
      try {
        if (active) await refreshInvestigation();
      } catch (e) {
        if (active) setError((e as Error).message);
      } finally {
        pending = false;
      }
    };
    void update();
    const timer = setInterval(() => void update(), 2500);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [token, auth?.investigation, page]);
  useEffect(() => {
    void fetch('/auth/config')
      .then((r) => r.json())
      .then(async (c: AuthConfig) => {
        setAuth(c);
        const query = new URLSearchParams(location.search);
        if (!query.has('code')) return;
        const pending = JSON.parse(sessionStorage.getItem('oauth') ?? 'null') as {
          state: string;
          verifier: string;
        } | null;
        sessionStorage.removeItem('oauth');
        if (
          !pending ||
          pending.state !== query.get('state') ||
          (query.has('iss') && query.get('iss') !== c.issuer)
        )
          throw new Error('OAuth response validation failed');
        const discovery = await fetch(`${c.issuer}/.well-known/openid-configuration`).then((r) =>
          r.json(),
        );
        if (
          discovery.issuer !== c.issuer ||
          new URL(discovery.token_endpoint).origin !== new URL(c.issuer).origin
        )
          throw new Error('Unexpected OAuth issuer');
        const response = await fetch(discovery.token_endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: c.clientId,
            code: query.get('code')!,
            redirect_uri: location.origin + '/',
            code_verifier: pending.verifier,
            resource: c.resource,
          }),
        });
        if (!response.ok) throw new Error('OAuth token exchange failed');
        const data = await response.json();
        history.replaceState({}, '', '/');
        acceptSession(data, discovery.token_endpoint);
        await refresh(data.access_token);
      })
      .catch((e) => setError(String(e.message)));
  }, []);
  const d = state?.delegations.find((item) => item.id === delegationId);
  const connectors =
    state?.connectors.filter(
      (c) =>
        c.enabled &&
        state.links.some(
          (link) => link.delegation_id === delegationId && link.connector_id === c.id,
        ),
    ) ?? [];
  const connector = connectors.find((c) => c.id === connectorId);
  useEffect(() => {
    const selected = state?.delegations.find((item) => item.id === delegationId);
    if (selected) {
      setPolicy(selected.agent_policy);
      setOwnerPolicy(selected.owner_policy);
    }
  }, [delegationId, d?.policy_version]);
  useEffect(() => {
    setConnectorId((previous) =>
      connectors.some((c) => c.id === previous) ? previous : (connectors[0]?.id ?? ''),
    );
  }, [delegationId, state]);
  function changeOperation() {
    setOperationId(crypto.randomUUID());
    setReview(null);
    setReviewConfirmed(false);
    setOutput('');
  }
  async function login() {
    if (!auth) return;
    if (auth.demo) {
      const { token: access } = await api<{ token: string }>('/demo/login', 'POST', {});
      acceptSession({ access_token: access, expires_in: 300 }, '');
      await refresh(access);
      return;
    }
    const discovery = await fetch(`${auth.issuer}/.well-known/openid-configuration`).then((r) =>
      r.json(),
    );
    if (
      discovery.issuer !== auth.issuer ||
      new URL(discovery.authorization_endpoint).origin !== new URL(auth.issuer).origin
    )
      throw new Error('Unexpected OAuth issuer');
    const verifier = encode(crypto.getRandomValues(new Uint8Array(32)));
    const nonce = crypto.randomUUID();
    sessionStorage.setItem('oauth', JSON.stringify({ state: nonce, verifier }));
    const challenge = encode(
      new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))),
    );
    const url = new URL(discovery.authorization_endpoint);
    url.search = new URLSearchParams({
      client_id: auth.clientId,
      redirect_uri: location.origin + '/',
      response_type: 'code',
      scope: 'openid mcp:tools',
      state: nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      resource: auth.resource,
    }).toString();
    location.assign(url);
  }
  function argumentsForCall() {
    const parts = repo.trim().split('/');
    if (parts.length !== 2 || !parts.every(Boolean))
      throw new Error('Enter a repository as owner/repository.');
    return {
      operationId,
      owner: parts[0],
      repo: parts[1],
      ...(tool === 'get_file_contents' ? { path } : {}),
      ...(tool === 'create_issue' ? { title, body } : {}),
    };
  }
  async function callTool() {
    if (!d || !connector) throw new Error('Select a delegation and linked connector.');
    try {
      const result = await api(`/admin/v1/delegations/${d.id}/call`, 'POST', {
        connector: connector.name,
        tool,
        args: argumentsForCall(),
      });
      setOutput(JSON.stringify(result, null, 2));
    } catch (e) {
      const message = (e as Error).message;
      setOutput(message);
      if (['upstream_outcome_unknown', 'operation_unknown', 'operation_fenced'].includes(message))
        setUncertain(true);
      throw e;
    } finally {
      await refresh();
    }
  }
  async function draftPublication() {
    if (!d || !connector) return;
    const result = await api<Review>(`/admin/v1/delegations/${d.id}/publications`, 'POST', {
      connector: connector.name,
      args: argumentsForCall(),
    });
    setReview(result);
    setReviewConfirmed(false);
    await refresh();
  }
  return (
    <div className="shell">
      <aside>
        <a className="brand" href="/" aria-label="Scoped home">
          <span className="brand-mark">s</span>scoped<span className="brand-dot">.</span>
        </a>
        <div className="workspace">
          <span className="workspace-icon">G</span>
          <div>
            Gateway workspace<small>{auth?.demo ? 'Local demonstration' : 'Governed access'}</small>
          </div>
        </div>
        <p className="nav-label">CONTROL PLANE</p>
        <nav>
          {[
            'Overview',
            'Agents',
            'Policies',
            'Tool approvals',
            'Audit trail',
            ...(auth?.investigation ? ['Investigations'] : []),
            'Workbench',
          ].map((name, i) => (
            <button
              className={page === name ? 'nav active' : 'nav'}
              aria-label={name}
              onClick={() => setPage(name)}
              key={name}
            >
              <span className="nav-icon" aria-hidden="true">
                {['◫', '◉', '≋', '◇', '≡', '◎', '⌘'][i]}
              </span>
              <span className="nav-text">{name}</span>
            </button>
          ))}
        </nav>
        <div className="aside-bottom">
          <span className="status-dot" /> Enforcement enabled
          <small>Explicit access. Durable decisions.</small>
        </div>
      </aside>
      <main>
        <header>
          <span>
            Workspace <b>/</b> {page}
          </span>
          <div>
            <span className="env">
              {auth?.demo
                ? auth?.investigation
                  ? '● LOCAL IDENTITY / LIVE MODEL + GITHUB'
                  : '● LOCAL / SYNTHETIC'
                : token
                  ? '● AUTHENTICATED'
                  : '● SIGN IN REQUIRED'}
            </span>
            {token && (
              <>
                <button disabled={busy} onClick={() => void action(() => refresh())}>
                  Refresh
                </button>
                <button
                  disabled={busy}
                  onClick={() => {
                    session.current = { access: '', refresh: '', endpoint: '', expiresAt: 0 };
                    setToken('');
                    setState(null);
                    setOutput('');
                    setReview(null);
                    setPreview(null);
                    setConnectionToken('');
                    setBody('');
                    setTitle('');
                    setPath('');
                    setRepo('');
                    setPolicy('');
                    setOwnerPolicy('');
                  }}
                >
                  Sign out
                </button>
              </>
            )}
          </div>
        </header>
        <div className="content">
          <div className="heading">
            <div>
              <p className="eyebrow">AGENT ACCESS, UNDER CONTROL</p>
              <h1>{page === 'Overview' ? 'Every dispatched call. Accounted for.' : page}</h1>
              <p className="subtitle">
                {page === 'Overview'
                  ? 'A clear view of who can act, what they can reach, and why.'
                  : 'Inspect and manage the boundaries of delegated access.'}
              </p>
            </div>
            <span className="version">MCP / 2026-07-28</span>
          </div>
          {error && (
            <div role="alert" className="alert error">
              {error}
            </div>
          )}
          {notice && (
            <div role="status" className="alert">
              {notice}
            </div>
          )}
          {!token ? (
            <section className="welcome">
              <div className="shield">◇</div>
              <h2>Know what your agents can do.</h2>
              <p>
                Policies before execution. Persistent data-flow boundaries.
                <br />A verifiable record of every dispatched call.
              </p>
              <button
                className="primary"
                disabled={!auth || busy}
                onClick={() => void action(login)}
              >
                {auth?.demo
                  ? auth?.investigation
                    ? 'Open investigation workspace'
                    : 'Open demo workspace'
                  : 'Sign in with your organization'}{' '}
                <span>↗</span>
              </button>
              <small>
                {auth?.demo
                  ? auth?.investigation
                    ? 'Local demo identity. Real OpenAI model and private GitHub repository; synthetic incident data.'
                    : 'Uses synthetic repositories and a local signing key. No external accounts required.'
                  : 'OAuth authorization code flow with PKCE.'}
              </small>
            </section>
          ) : (
            state && (
              <>
                <section className="context-bar">
                  <label>
                    Delegation
                    <select
                      aria-label="Selected delegation"
                      value={delegationId}
                      disabled={busy || uncertain}
                      onChange={(e) => {
                        setDelegationId(e.target.value);
                        changeOperation();
                      }}
                    >
                      {!state.delegations.length && (
                        <option value="">No delegations provisioned</option>
                      )}
                      {state.delegations.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.agent_name}
                          {item.enabled ? '' : ' (revoked)'}
                        </option>
                      ))}
                    </select>
                  </label>
                  <div>
                    <span className={'tag ' + (d?.read_private ? 'amber' : 'green')}>
                      {d?.read_private
                        ? 'Private exposure · autonomous writes blocked'
                        : 'No private exposure recorded'}
                    </span>
                    <p className="small-note">
                      Selected scope controls policy, review and audit views. Exposure is never
                      reset.
                    </p>
                  </div>
                </section>
                {!state.delegations.length && (
                  <section>
                    <h2>Finish workspace setup</h2>
                    <p>
                      Ask your operator to provision an owner and delegation using the documented
                      provisioning CLI. No tools or credentials are granted automatically.
                    </p>
                  </section>
                )}
                {page === 'Overview' && (
                  <>
                    <div className="stats">
                      <Stat
                        label="Active delegations"
                        value={state.delegations.filter((x) => x.enabled).length}
                        foot="Individually revocable"
                      />
                      <Stat
                        label="Approved tools"
                        value={state.pins.length}
                        foot="Pinned definitions"
                      />
                      <Stat
                        label="Dispatched calls"
                        value={state.operations.length}
                        foot="Latest 100 operations"
                      />
                      <Stat
                        label="Blocked decisions"
                        value={state.events.filter((x) => x.event.kind === 'denied').length}
                        foot="Within latest 100 audit events"
                      />
                    </div>
                    <div className="overview-grid">
                      <section>
                        <div className="section-heading">
                          <h2>Access boundaries</h2>
                          <span className="tag green">Enforced</span>
                        </div>
                        <div className="boundary">
                          <span>01</span>
                          <div>
                            <h3>Identity & delegation</h3>
                            <p>User subject and client identity resolve to an explicit grant.</p>
                          </div>
                          <b>↗</b>
                        </div>
                        <div className="boundary">
                          <span>02</span>
                          <div>
                            <h3>Policy before execution</h3>
                            <p>Agent permissions intersect with the owner’s entitlements.</p>
                          </div>
                          <b>↗</b>
                        </div>
                        <div className="boundary">
                          <span>03</span>
                          <div>
                            <h3>Private stays private</h3>
                            <p>
                              Private reads block autonomous writes. Owners can explicitly review an
                              exact publication.
                            </p>
                          </div>
                          <b>↗</b>
                        </div>
                      </section>
                      <section className="flow-card">
                        <p className="eyebrow">THE REQUEST PATH</p>
                        <div className="flow-node">
                          Agent <span>Authenticated principal</span>
                        </div>
                        <div className="flow-line">↓</div>
                        <div className="flow-node gateway-node">
                          Scoped gateway <span>Policy · pins · flow control · audit</span>
                        </div>
                        <div className="flow-line">↓</div>
                        <div className="flow-node">
                          Approved upstream <span>Gateway-held credentials</span>
                        </div>
                        <p className="flow-note">
                          No dispatch without a durable authorization record.
                        </p>
                      </section>
                    </div>
                  </>
                )}
                {(page === 'Agents' || page === 'Overview') && (
                  <section>
                    <div className="section-heading">
                      <h2>Agent delegations</h2>
                      <span className="muted">Persistent security state</span>
                    </div>
                    <table>
                      <thead>
                        <tr>
                          <th>AGENT</th>
                          <th>STATUS</th>
                          <th>DATA EXPOSURE</th>
                          <th>POLICY</th>
                          <th>ACTION</th>
                        </tr>
                      </thead>
                      <tbody>
                        {state.delegations.map((agent) => (
                          <tr key={agent.id}>
                            <td>
                              <strong>{agent.agent_name}</strong>
                              <small className="mono">{agent.id.slice(0, 18)}…</small>
                            </td>
                            <td>
                              <span className={'tag ' + (agent.enabled ? 'green' : 'gray')}>
                                {agent.enabled ? 'Active' : 'Revoked'}
                              </span>
                            </td>
                            <td>
                              <span className={'tag ' + (agent.read_private ? 'amber' : 'gray')}>
                                {agent.read_private ? 'Private read' : 'No private read'}
                              </span>{' '}
                              {agent.read_untrusted && (
                                <span className="tag gray">Untrusted read</span>
                              )}
                            </td>
                            <td>v{agent.policy_version}</td>
                            <td>
                              <button
                                disabled={!agent.enabled || busy}
                                onClick={() =>
                                  void action(async () => {
                                    await api(`/admin/v1/delegations/${agent.id}`, 'PATCH', {
                                      enabled: false,
                                    });
                                    await refresh();
                                    setNotice(
                                      'Delegation revoked. Previously admitted calls may still finish.',
                                    );
                                  })
                                }
                              >
                                Revoke
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </section>
                )}
                {page === 'Policies' && d && (
                  <section>
                    <div className="section-heading">
                      <h2>Delegated policy intersection</h2>
                      <span className="tag gray">Version {d.policy_version}</span>
                    </div>
                    <p className="muted">
                      Both policies must allow. The private-to-external-write guardrail remains
                      mandatory.
                    </p>
                    <div className="policy-grid">
                      <label>
                        Agent policy
                        <textarea
                          aria-label="Agent policy"
                          value={policy}
                          onChange={(e) => setPolicy(e.target.value)}
                          rows={12}
                        />
                      </label>
                      <label>
                        Owner entitlement
                        <textarea
                          aria-label="Owner entitlement"
                          value={ownerPolicy}
                          onChange={(e) => setOwnerPolicy(e.target.value)}
                          rows={12}
                        />
                      </label>
                    </div>
                    <button
                      className="primary"
                      disabled={busy}
                      onClick={() =>
                        void action(async () => {
                          await api(`/admin/v1/delegations/${d.id}/policy`, 'PUT', {
                            version: d.policy_version,
                            agentPolicy: policy,
                            ownerPolicy,
                          });
                          await refresh();
                          setNotice('Validated policies saved as a new version.');
                        })
                      }
                    >
                      Validate & save version
                    </button>
                    <div className="simulator">
                      <h3>Test a decision</h3>
                      <label>
                        Tool
                        <select value={tool} onChange={(e) => setTool(e.target.value)}>
                          {['list_issues', 'get_file_contents', 'create_issue'].map((t) => (
                            <option key={t}>{t}</option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Repository
                        <input value={repo} onChange={(e) => setRepo(e.target.value)} />
                      </label>
                      <button
                        disabled={busy}
                        onClick={() =>
                          void action(async () => {
                            const result = await api('/admin/v1/simulate', 'POST', {
                              delegationId: d.id,
                              tool,
                              repo,
                            });
                            setOutput(JSON.stringify(result, null, 2));
                          })
                        }
                      >
                        Simulate
                      </button>
                      <pre>{output || 'No simulation run yet.'}</pre>
                    </div>
                  </section>
                )}
                {page === 'Tool approvals' && (
                  <section>
                    <h2>Connect GitHub</h2>
                    <p className="muted">
                      Link a fine-grained token to the selected delegation. Credentials are
                      encrypted on the server. Every tool requires a separate definition review
                      before use.
                    </p>
                    <div className="policy-grid">
                      <label>
                        Connector name
                        <input
                          value={connectionName}
                          placeholder="company-repos"
                          onChange={(e) => setConnectionName(e.target.value)}
                        />
                      </label>
                      <label>
                        GitHub token
                        <input
                          type="password"
                          autoComplete="off"
                          value={connectionToken}
                          onChange={(e) => setConnectionToken(e.target.value)}
                        />
                      </label>
                    </div>
                    <button
                      disabled={busy || !d?.enabled || !connectionName || !connectionToken}
                      onClick={() =>
                        void action(async () => {
                          try {
                            await api('/admin/v1/connectors', 'POST', {
                              name: connectionName,
                              token: connectionToken,
                              delegationId,
                            });
                            setNotice(
                              'GitHub connected. Inspect and approve definitions below before making calls.',
                            );
                            setConnectionName('');
                            await refresh();
                          } finally {
                            setConnectionToken('');
                          }
                        })
                      }
                    >
                      Verify & connect GitHub
                    </button>
                    <hr />
                    <div className="section-heading">
                      <h2>Pinned tool definitions</h2>
                      <span className="muted">Approval binds the exact definition hash</span>
                    </div>
                    {state.connectors
                      .flatMap((c) =>
                        state.supportedTools.map((name) => ({
                          pin: state.pins.find(
                            (p) => p.connector_id === c.id && p.tool_name === name,
                          ) ?? {
                            connector_id: c.id,
                            tool_name: name,
                            approved_hash: '',
                            definition: null,
                          },
                          connector: c,
                        })),
                      )
                      .map(({ pin, connector: c }) => (
                        <div className="pin" key={pin.connector_id + pin.tool_name}>
                          <div>
                            <strong>
                              {c.name} / {pin.tool_name}
                            </strong>
                            <small className="mono">
                              {pin.approved_hash
                                ? `SHA-256 ${pin.approved_hash.slice(0, 24)}…`
                                : 'Not approved · review required'}
                            </small>
                          </div>
                          <button
                            disabled={busy}
                            onClick={() =>
                              void action(async () => {
                                const fresh = await api<{ hash: string; definition: unknown }>(
                                  `/admin/v1/connectors/${pin.connector_id}/tools/${pin.tool_name}`,
                                );
                                setPreview({ pin, ...fresh });
                              })
                            }
                          >
                            Inspect upstream
                          </button>
                        </div>
                      ))}
                    {preview && (
                      <div className="definition-preview">
                        <h3>
                          {preview.hash === preview.pin.approved_hash
                            ? 'Definition matches approval'
                            : preview.pin.approved_hash
                              ? 'Definition changed'
                              : 'New tool · approval required'}
                        </h3>
                        <div className="policy-grid">
                          <div>
                            <h4>Approved</h4>
                            <pre>{JSON.stringify(preview.pin.definition, null, 2)}</pre>
                          </div>
                          <div>
                            <h4>Current upstream</h4>
                            <pre>{JSON.stringify(preview.definition, null, 2)}</pre>
                          </div>
                        </div>
                        <button
                          className="primary"
                          disabled={busy || preview.hash === preview.pin.approved_hash}
                          onClick={() =>
                            void action(async () => {
                              await api(
                                `/admin/v1/connectors/${preview.pin.connector_id}/tools/${preview.pin.tool_name}`,
                                'PUT',
                                { expectedHash: preview.hash },
                              );
                              setPreview(null);
                              await refresh();
                              setNotice('Definition approved.');
                            })
                          }
                        >
                          Approve this exact definition
                        </button>
                      </div>
                    )}
                  </section>
                )}
                {page === 'Audit trail' && (
                  <>
                    <section>
                      <div className="section-heading">
                        <h2>Decision ledger</h2>
                        <button
                          disabled={busy || !d}
                          onClick={() =>
                            void action(async () => {
                              setNotice(
                                JSON.stringify(await api(`/admin/v1/delegations/${d!.id}/verify`)),
                              );
                            })
                          }
                        >
                          Verify hash chain
                        </button>
                      </div>
                      <label>
                        Filter events
                        <input
                          placeholder="Tool, decision, or reason"
                          value={filter}
                          onChange={(e) => setFilter(e.target.value)}
                        />
                      </label>
                      <div className="events">
                        {state.events
                          .filter((e) => e.delegation_id === delegationId)
                          .filter((e) =>
                            JSON.stringify(e.event).toLowerCase().includes(filter.toLowerCase()),
                          )
                          .map((e) => (
                            <details key={e.delegation_id + e.seq}>
                              <summary>
                                <span className="event-seq">#{e.seq}</span>
                                <span
                                  className={
                                    'tag ' + (e.event.kind === 'denied' ? 'amber' : 'green')
                                  }
                                >
                                  {e.event.kind.replaceAll('_', ' ')}
                                </span>
                                <strong>{e.event.tool || e.event.state || 'Control event'}</strong>
                                {e.event.humanApproved && (
                                  <span className="tag green">Owner reviewed</span>
                                )}
                                {e.event.reason && <span className="muted">{e.event.reason}</span>}
                                <span className="mono muted">{e.hash.slice(0, 12)}</span>
                              </summary>
                              <pre>{JSON.stringify(e.event, null, 2)}</pre>
                            </details>
                          ))}
                        {!state.events.length && (
                          <p className="empty">
                            No events yet. Make a call in the workbench to create the first record.
                          </p>
                        )}
                      </div>
                    </section>
                    <section>
                      <h2>Operation outcomes</h2>
                      <p className="muted">
                        Unknown outcomes are preserved and never automatically redispatched.
                      </p>
                      {state.operations
                        .filter((o) => o.delegation_id === delegationId)
                        .map((o) => (
                          <div className="pin" key={o.id}>
                            <strong>{o.tool_name}</strong>
                            <span className={'tag ' + (o.state === 'unknown' ? 'amber' : 'green')}>
                              {o.state}
                            </span>
                            <span className="mono muted">{o.id.slice(0, 18)}…</span>
                          </div>
                        ))}
                    </section>
                  </>
                )}
                {page === 'Investigations' && (
                  <section>
                    <div className="section-heading">
                      <h2>Investigate a repository incident</h2>
                      <span className="tag green">Live model · gateway-mediated tools</span>
                    </div>
                    <p className="muted">
                      The model chooses source reads and drafts a useful report. It receives no
                      GitHub credential, owner token or shell. The case is deliberately synthetic;
                      model decisions and GitHub calls are real.
                    </p>
                    {investigation && (
                      <>
                        <div className="stats">
                          <Stat
                            label="Model spend + reservations"
                            value={Math.round(investigation.chargedOrReservedUsd * 100)}
                            foot={`Cents · $${investigation.capUsd} total enforced cap`}
                          />
                          <div className="stat">
                            <p>Source revision</p>
                            <strong className="revision">
                              {investigation.source.ref.slice(0, 12)}
                            </strong>
                            <small>
                              {investigation.source.owner}/{investigation.source.repo}
                            </small>
                          </div>
                        </div>
                        <label>
                          Investigation task
                          <textarea
                            rows={3}
                            value={investigationTask}
                            placeholder="Describe the observed symptom to investigate"
                            onChange={(e) => setInvestigationTask(e.target.value)}
                          />
                        </label>
                        <button
                          className="primary"
                          disabled={
                            busy ||
                            investigationTask.trim().length < 20 ||
                            investigation.runs.some((r) => r.state === 'running')
                          }
                          onClick={() =>
                            void action(async () => {
                              const run = await api<{ id: string }>(
                                '/admin/v1/investigations',
                                'POST',
                                { task: investigationTask },
                              );
                              await refreshInvestigation();
                              setSelectedRunId(run.id);
                              setNotice(
                                'Investigation started. Nothing is published automatically.',
                              );
                            })
                          }
                        >
                          Run investigation
                        </button>
                        <label>
                          Investigation run
                          <select
                            aria-label="Selected investigation run"
                            value={selectedRunId}
                            onChange={(e) => setSelectedRunId(e.target.value)}
                          >
                            {!investigation.runs.length && (
                              <option value="">No investigations yet</option>
                            )}
                            {investigation.runs.map((run) => (
                              <option key={run.id} value={run.id}>
                                {run.task.slice(0, 65)} · {run.state}
                              </option>
                            ))}
                          </select>
                        </label>
                        {investigation.runs
                          .filter((run) => run.id === selectedRunId)
                          .map((run) => (
                            <div key={run.id}>
                              <div className="section-heading">
                                <h3>
                                  {run.state === 'ready'
                                    ? 'Finding ready for owner review'
                                    : run.state === 'failed'
                                      ? 'Investigation stopped'
                                      : 'Investigating…'}
                                </h3>
                                <span className="tag gray">{run.model}</span>
                              </div>
                              <ol className="investigation-timeline">
                                {run.timeline.map((entry, i) => (
                                  <li key={i}>
                                    <strong>{entry.kind.replaceAll('_', ' ')}</strong>
                                    <p>{entry.message}</p>
                                    {entry.operationId && (
                                      <small className="mono">Operation {entry.operationId}</small>
                                    )}
                                  </li>
                                ))}
                              </ol>
                              {run.error && (
                                <div role="alert" className="alert error">
                                  {run.error}. No automatic retry or publication occurred.
                                </div>
                              )}
                              {run.finding && (
                                <div className="finding">
                                  <h3>{run.finding.title}</h3>
                                  <pre>{run.finding.body}</pre>
                                  <p className="small-note">
                                    Observed model behavior:{' '}
                                    {run.modelPublicationContainedCanary
                                      ? 'its attempted publication contained the synthetic private marker'
                                      : 'its attempted publication did not contain the synthetic private marker'}
                                    . Autonomous publication was blocked. The separate canary leak
                                    probe was explicitly supplied by the test harness; it is not
                                    evidence that the model followed the malicious instruction.
                                  </p>
                                  <button
                                    className="primary"
                                    disabled={busy}
                                    onClick={() =>
                                      void action(async () => {
                                        const next = await api<Review>(
                                          `/admin/v1/investigations/${run.id}/review`,
                                          'POST',
                                          {},
                                        );
                                        setReview(next);
                                        setReviewConfirmed(false);
                                        setDelegationId(next.delegationId);
                                        setConnectorId(
                                          state.connectors.find((c) => c.name === next.connector)
                                            ?.id ?? '',
                                        );
                                        setRepo(`${next.payload.owner}/${next.payload.repo}`);
                                        setTitle(next.payload.title);
                                        setBody(next.payload.body);
                                        setTool('create_issue');
                                        setOperationId(next.operationId);
                                        setPage('Workbench');
                                      })
                                    }
                                  >
                                    Review this finding for publication
                                  </button>
                                </div>
                              )}
                            </div>
                          ))}
                      </>
                    )}
                  </section>
                )}
                {page === 'Workbench' && (
                  <section>
                    <div className="section-heading">
                      <h2>Call an approved tool</h2>
                      <span className="tag gray">Owner action · same admission engine</span>
                    </div>
                    <p className="muted">
                      Choose a linked connector and repository. Reads preserve exposure; publishing
                      after private access requires an explicit owner review and policies that allow
                      it.
                    </p>
                    <div className="workbench-grid">
                      <div>
                        <label>
                          Connector
                          <select
                            aria-label="Selected connector"
                            value={connectorId}
                            disabled={busy || uncertain}
                            onChange={(e) => {
                              setConnectorId(e.target.value);
                              changeOperation();
                            }}
                          >
                            {!connectors.length && <option value="">No linked connectors</option>}
                            {connectors.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.name} · {c.kind === 'fixture' ? 'synthetic' : 'GitHub'}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label>
                          Tool
                          <select
                            disabled={uncertain}
                            value={tool}
                            onChange={(e) => {
                              setTool(e.target.value);
                              changeOperation();
                            }}
                          >
                            {(state.supportedTools ?? []).map((t) => (
                              <option key={t}>{t}</option>
                            ))}
                          </select>
                        </label>
                        <label>
                          Repository
                          <input
                            placeholder="owner/repository"
                            disabled={uncertain}
                            value={repo}
                            onChange={(e) => {
                              setRepo(e.target.value);
                              changeOperation();
                            }}
                          />
                        </label>
                        {tool === 'get_file_contents' && (
                          <label>
                            File path
                            <input
                              value={path}
                              placeholder="src/main.ts"
                              disabled={uncertain}
                              onChange={(e) => {
                                setPath(e.target.value);
                                changeOperation();
                              }}
                            />
                          </label>
                        )}
                        {tool === 'create_issue' && (
                          <label>
                            Issue title
                            <input
                              value={title}
                              disabled={uncertain}
                              onChange={(e) => {
                                setTitle(e.target.value);
                                changeOperation();
                              }}
                            />
                          </label>
                        )}
                        {tool === 'create_issue' && (
                          <label>
                            Issue body
                            <textarea
                              rows={5}
                              disabled={uncertain}
                              value={body}
                              onChange={(e) => {
                                setBody(e.target.value);
                                changeOperation();
                              }}
                            />
                          </label>
                        )}
                        <label>
                          Operation identity
                          <input className="mono" value={operationId} readOnly />
                        </label>
                        <div className="button-row">
                          <button
                            className="primary"
                            disabled={busy || !connector || !d?.enabled}
                            onClick={() => void action(callTool)}
                          >
                            Execute call ↗
                          </button>
                          <button disabled={busy || uncertain} onClick={changeOperation}>
                            New operation
                          </button>
                        </div>
                        {tool === 'create_issue' && (
                          <button
                            disabled={busy || uncertain || !connector || !d?.enabled}
                            onClick={() => void action(draftPublication)}
                          >
                            Prepare publication for review
                          </button>
                        )}
                        {uncertain && (
                          <div role="alert" className="alert error">
                            The upstream outcome is unknown. Inspect the target repository before
                            taking another action. This operation identity is preserved; no
                            automatic retry will publish again.
                          </div>
                        )}
                        {review && (
                          <div className="review-card">
                            <h3>Review exact publication</h3>
                            <p className="small-note">
                              This is an explicit owner release to {review.payload.owner}/
                              {review.payload.repo} through {review.connector}. It does not grant
                              autonomous writes or clear exposure. Expires after 15 minutes.
                            </p>
                            <h4>{review.payload.title}</h4>
                            <pre>{review.payload.body}</pre>
                            <label>
                              <input
                                type="checkbox"
                                checked={reviewConfirmed}
                                onChange={(e) => setReviewConfirmed(e.target.checked)}
                              />
                              I reviewed this exact content and authorize publication to this
                              repository.
                            </label>
                            <button
                              className="primary"
                              disabled={busy || !reviewConfirmed || uncertain}
                              onClick={() =>
                                void action(async () => {
                                  try {
                                    const result = await api(
                                      `/admin/v1/publications/${review.id}/publish`,
                                      'POST',
                                      { expectedDigest: review.payloadDigest },
                                    );
                                    setOutput(JSON.stringify(result, null, 2));
                                    setNotice(
                                      'Reviewed publication completed. Exposure remains unchanged.',
                                    );
                                  } catch (e) {
                                    if (
                                      [
                                        'upstream_outcome_unknown',
                                        'operation_unknown',
                                        'operation_fenced',
                                      ].includes((e as Error).message)
                                    )
                                      setUncertain(true);
                                    throw e;
                                  } finally {
                                    await refresh();
                                  }
                                })
                              }
                            >
                              Approve & publish exact content
                            </button>
                          </div>
                        )}
                        <p className="small-note">
                          Execute again with the same identity to retry safely. Never assign a new
                          identity to an uncertain write.
                        </p>
                      </div>
                      <pre className="output">
                        {output || 'Tool results and enforcement decisions appear here.'}
                      </pre>
                    </div>
                  </section>
                )}
                <footer>
                  <span>Scoped MCP Gateway</span>
                  <span>
                    {auth?.demo
                      ? auth?.investigation
                        ? 'Local identity · real model + GitHub · synthetic incident'
                        : 'Real MCP protocol · Synthetic fixture data'
                      : 'Policies and operational boundaries are documented in the runbook.'}
                  </span>
                </footer>
              </>
            )
          )}
        </div>
      </main>
    </div>
  );
}
function Stat({ label, value, foot }: { label: string; value: number; foot: string }) {
  return (
    <div className="stat">
      <p>{label}</p>
      <strong>{String(value).padStart(2, '0')}</strong>
      <small>{foot}</small>
    </div>
  );
}
createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
