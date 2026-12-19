import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';

export type Attestation = components['schemas']['RecordedAttestation'];

const TIERS: Record<string, string> = { native: 'native', docker: 'docker' };
const SYSTEMS: Record<string, string> = { linux: 'Linux', macos: 'macOS', windows: 'Windows', freebsd: 'FreeBSD' };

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
