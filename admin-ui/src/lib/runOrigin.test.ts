import { describe, expect, it } from 'vitest';
import { runOrigin } from './runOrigin';

describe('runOrigin', () => {
  it('names the sandbox and the system of a run', () => {
    expect(runOrigin({ kind: 'sandbox', tier: 'native', os: 'macos', assurance: 'asserted' })).toBe('Sandbox · native · macOS');
  });

  it('says so when a request came from outside one', () => {
    expect(runOrigin({ kind: 'unattested' })).toBe('Outside the sandbox');
  });

  it('says nothing where nothing was asked', () => {
    expect(runOrigin(null)).toBeNull();
    expect(runOrigin(undefined)).toBeNull();
  });

  it('shows a system it does not know as stored', () => {
    expect(runOrigin({ kind: 'sandbox', tier: 'native', os: 'plan9', assurance: 'asserted' })).toContain('plan9');
  });
});
