import { afterEach, describe, expect, it } from 'vitest';
import { overwriteGetLocale } from './paraglide/runtime.js';
import { transformScopeLabel } from './transformScopes';

const SCOPES = ['global', 'system_prompt', 'messages', 'tools', 'text', 'tool', 'thinking'];

describe('transformScopeLabel', () => {
  afterEach(() => overwriteGetLocale(() => 'en'));

  it('names every scope with words of its own, in both languages', () => {
    for (const locale of ['en', 'fr'] as const) {
      overwriteGetLocale(() => locale);
      const names = SCOPES.map(transformScopeLabel);
      expect(new Set(names).size).toBe(SCOPES.length);
      expect(names).not.toContain('system_prompt');
      expect(names).not.toContain('global');
    }
  });

  it('shows a scope it does not know as it is', () => {
    expect(transformScopeLabel('later_scope')).toBe('later_scope');
  });
});
