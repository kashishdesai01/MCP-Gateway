import { describe, expect, it } from 'vitest';
import { config } from '../src/config.js';
import { checkEndpoint } from '../src/upstream.js';

const local = {
  MODE: 'local',
  AUTH_MODE: 'oidc',
  DATABASE_URL: 'postgresql://gateway_runtime@db/gateway_switchyard?sslmode=disable',
  AUTH_ISSUER: 'http://127.0.0.1:18490/realms/switchyard',
  AUTH_JWKS_URL: 'http://keycloak:8080/realms/switchyard/protocol/openid-connect/certs',
  RESOURCE_URI: 'http://127.0.0.1:18401/mcp',
  CREDENTIAL_MASTER_KEY: '01'.repeat(32),
  AUDIT_HMAC_KEY: '02'.repeat(32),
};

describe('authenticated local container configuration', () => {
  it('permits explicit local container mode with real OIDC', () => {
    expect(config(local).MODE).toBe('local');
  });
  it('does not permit synthetic identity in local mode', () => {
    expect(() => config({ ...local, AUTH_MODE: 'demo' })).toThrow();
  });
  it('requires a loopback public URL in local mode', () => {
    expect(() => config({ ...local, RESOURCE_URI: 'http://public.example/mcp' })).toThrow();
  });
  it('preserves production TLS and identity guards', () => {
    expect(() => config({ ...local, MODE: 'production' })).toThrow();
    expect(() => config({ ...local, MODE: 'production', AUTH_MODE: 'demo' })).toThrow();
  });
  it('does not open local fixture upstreams outside demo mode', () => {
    expect(() =>
      checkEndpoint(
        {
          id: 'c',
          owner_id: 'o',
          name: 'fixture',
          kind: 'fixture',
          endpoint: 'http://localhost:4100/mcp',
          credential: 'unused',
          enabled: true,
        },
        'local',
      ),
    ).toThrow();
  });
});
