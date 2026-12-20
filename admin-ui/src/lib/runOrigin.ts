import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';

export type Attestation = components['schemas']['RecordedAttestation'];

const TIERS: Record<string, string> = { native: 'native', docker: 'docker' };
const SYSTEMS: Record<string, string> = { linux: 'Linux', macos: 'macOS', windows: 'Windows', freebsd: 'FreeBSD' };

/** The sandbox a run stated, as its two labels; `null` outside one. */
export function runSandbox(attestation: Attestation | null | undefined): { container: boolean; tier: string; os: string } | null {
  if (attestation?.kind !== 'sandbox') return null;
  const container = attestation.tier === 'docker';
  return {
    container,
    tier: container ? m.run_tier_container() : attestation.tier === 'native' ? m.run_tier_native() : attestation.tier,
    os: SYSTEMS[attestation.os] ?? attestation.os,
  };
}

/** Where a request was sent from, in words; `null` where nothing was asked.
 *  A value this build does not know is shown as it is stored. */
export function runOrigin(attestation: Attestation | null | undefined): string | null {
  if (!attestation) return null;
  if (attestation.kind === 'unattested') return m.audit_run_outside();
  return m.audit_run_sandbox({
    tier: TIERS[attestation.tier] ?? attestation.tier,
    os: SYSTEMS[attestation.os] ?? attestation.os,
  });
}

const LINK_DAYS = 15;
const DAY_MS = 24 * 60 * 60 * 1000;

/** The window a link from a request at `at` opens its run in: the days around
 *  it, within the 31 the runs list reads. */
export function runLinkWindow(at: string): { start: string; end: string } {
  const t = Date.parse(at);
  return { start: new Date(t - LINK_DAYS * DAY_MS).toISOString(), end: new Date(t + LINK_DAYS * DAY_MS).toISOString() };
}
