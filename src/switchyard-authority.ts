import type { Authority, Args, Envelope, Operation } from './switchyard-core.js';
import { GatewayError } from './errors.js';

export class AuthorityHttp implements Authority {
  constructor(
    readonly base: string,
    readonly secret: string,
  ) {}
  async request(path: string, body: unknown, auth?: Envelope): Promise<unknown> {
    let response: Response;
    try {
      response = await fetch(this.base + '/internal/authority/' + path, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(10000),
        headers: {
          'Content-Type': 'application/json',
          'X-Switchyard-Service': this.secret,
          ...(auth
            ? { Authorization: auth.authorization, 'X-Switchyard-Session': auth.sessionToken }
            : {}),
        },
        body: JSON.stringify(body),
      });
      if (!response.ok)
        throw new GatewayError('authority_denied', response.status < 500 ? 403 : 503);
      const reader = response.body!.getReader();
      let size = 0;
      const chunks: Buffer[] = [];
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 70000) {
          await reader.cancel();
          throw new Error('limit');
        }
        chunks.push(Buffer.from(value));
      }
      return JSON.parse(Buffer.concat(chunks).toString());
    } catch (error) {
      if (error instanceof GatewayError) throw error;
      throw new GatewayError('authority_unavailable', 503);
    }
  }
  async catalog(auth: Envelope) {
    return (await this.request('catalog', {}, auth)) as { capabilities: Record<string, string[]> };
  }
  async read(auth: Envelope, tool: string, args: Args) {
    return await this.request('read', { tool, args }, auth);
  }
  async state(auth: Envelope, operationId: string, tool: string, args: Args) {
    return (await this.request(
      'state',
      { operation_id: operationId, tool, args },
      auth,
    )) as Operation;
  }
  async admit(auth: Envelope, operationId: string, tool: string, args: Args) {
    return (await this.request(
      'admit',
      { operation_id: operationId, tool, args, approval_token: auth.approvalToken },
      auth,
    )) as { state: string; result?: unknown; dispatch_nonce?: string };
  }
  async finish(operationId: string, nonce: string, result?: unknown) {
    await this.request('finish', {
      operation_id: operationId,
      dispatch_nonce: nonce,
      result: result ?? null,
    });
  }
  async reconcile(operationId: string, result: unknown) {
    await this.request('reconcile', { operation_id: operationId, result });
  }
}
