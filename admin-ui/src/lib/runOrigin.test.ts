import { describe, expect, it } from 'vitest';
import { figureSortFits } from './browse/sort';
import { runLinkWindow, runOrigin, runSandbox } from './runOrigin';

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

describe('runLinkWindow', () => {
  it('holds the request, within what the runs list reads', () => {
    const at = '2026-12-19T10:00:00.123456Z';
    const { start, end } = runLinkWindow(at);
    expect(Date.parse(start)).toBeLessThan(Date.parse(at));
    expect(Date.parse(end)).toBeGreaterThan(Date.parse(at));
    expect(figureSortFits({ kind: 'absolute', start, end })).toBe(true);
  });
});

describe('runSandbox', () => {
  it('labels both tiers, and one it does not know as stored', () => {
    const at = (tier: string) => runSandbox({ kind: 'sandbox', tier, os: 'freebsd', assurance: 'asserted' });
    expect(at('native')).toEqual({ container: false, tier: 'Native sandbox', os: 'FreeBSD' });
    expect(at('docker')).toEqual({ container: true, tier: 'Container sandbox', os: 'FreeBSD' });
    expect(at('vm')?.tier).toBe('vm');
  });

  it('is nothing outside a sandbox', () => {
    expect(runSandbox({ kind: 'unattested' })).toBeNull();
    expect(runSandbox(null)).toBeNull();
  });
});
