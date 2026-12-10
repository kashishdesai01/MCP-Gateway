import { describe, it, expect } from 'vitest';
import { extractFileText, reserveMicros, usageMicros } from '../src/investigation.js';

describe('investigation provider boundaries', () => {
  it('extracts source from nested gateway, MCP text and embedded resource envelopes', () => {
    const code = 'export const total = 2;\n';
    const upstream = {
      _meta: { logo: 'ignored' },
      content: [
        {
          type: 'resource',
          resource: { uri: 'repo://file', mimeType: 'text/javascript', text: code },
        },
      ],
    };
    expect(extractFileText({ content: [{ type: 'text', text: JSON.stringify(upstream) }] })).toBe(
      code,
    );
    expect(
      extractFileText({
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              encoding: 'base64',
              content: Buffer.from(code).toString('base64'),
            }),
          },
        ],
      }),
    ).toBe(code);
  });
  it('does not follow a download URL or accept an oversized source file', () => {
    expect(() => extractFileText({ download_url: 'https://example.invalid/secret' })).toThrow();
    expect(() => extractFileText({ text: 'x'.repeat(60001) })).toThrow();
  });
  it('reserves a conservative full request before calls and rejects invalid usage', () => {
    expect(reserveMicros('x'.repeat(1000))).toBeGreaterThan(usageMicros(1000, 3000));
    expect(() => reserveMicros('x'.repeat(120001))).toThrow('investigation_context_limit');
    expect(() => usageMicros(-1, 2)).toThrow('model_usage_invalid');
  });
});
