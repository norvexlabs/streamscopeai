/**
 * Typed helpers for common openapi-fetch patterns.
 * Eliminates `as any` casts for settings access and error extraction.
 */

import { adminApi } from './api-client';
import { extractError } from './server-errors';
import { m } from './paraglide/messages.js';
import { settingsPatchBody } from './settings-patch';
import type { components } from './generated/api-types';

/** Wire-shape of the per-tenant settings surface (GET/PATCH /api/v1/admin/settings). */
export type TenantSettings = components['schemas']['TenantSettings'];

/** Read-only block on `GET /api/v1/admin/settings` carrying the effective
 * value for every SYSTEM-defaulted setting after layering tenant override
 * over the SYSTEM default. A `null` field means *neither* layer is set. */
export type InheritedDefaults = components['schemas']['InheritedDefaults'];

/** Full settings response — flattened TenantSettings plus the read-only
 * `inherited` block. */
export type GetSettingsResponse = components['schemas']['GetSettingsResponse'];

/** Pull the inherited-defaults block off a settings response. Returns an
 * empty object when absent so callers can chain `inh.proxy_public_url`. */
export function extractInheritedDefaults(
  data: GetSettingsResponse | undefined | null,
): InheritedDefaults {
  return (data?.inherited ?? {}) as InheritedDefaults;
}

/** Identity accessor for a GET /api/v1/admin/settings response — returns the
 * typed settings object or an empty partial when the payload is absent. Kept
 * as a helper so callers share a single null-safe seam and can branch on
 * named fields (`s.agent_enabled`) instead of string-indexing a Record. */
export function extractSettings(data: TenantSettings | undefined | null): Partial<TenantSettings> {
  return (data ?? {}) as Partial<TenantSettings>;
}

export { extractError } from './server-errors';

/** Extract the optional `code` discriminator from an admin-api error envelope.
 * Returns null when absent. Used to switch UI behavior on specific error
 * conditions (e.g. `"upstream_unreachable"` offers a force bypass). */
export function extractErrorCode(err: unknown): string | null {
  if (err && typeof err === 'object') {
    const e = err as { error?: unknown };
    if (typeof e.error === 'object' && e.error && 'code' in e.error) {
      const code = (e.error as { code?: unknown }).code;
      if (typeof code === 'string' && code) return code;
    }
  }
  return null;
}

/** The refusals a server or endpoint write offers "Save anyway" for.
 *
 * Both are the reachability check reporting on the upstream rather than on the
 * request: nothing answered, or what answered refused the credential. Both are
 * an operator's to overrule — a provider may refuse the model list to a key
 * that serves chat perfectly well. Stated once, because a surface that offers
 * the override and one that does not disagree about whether the write is even
 * possible. */
const OVERRIDABLE_UPSTREAM_ERRORS = ['upstream_unreachable', 'upstream_credential_rejected'];

export function isOverridableUpstreamError(code: string | null | undefined): boolean {
  return !!code && OVERRIDABLE_UPSTREAM_ERRORS.includes(code);
}

/** Type-safe wrapper for PATCH /api/v1/admin/settings. Accepts a partial
 * TenantSettings so callers can ship only the fields they want to change.
 *
 * On the wire a `null` deletes the tenant's override (the setting falls back to
 * the platform default), so a `null` is sent only for a key named in `clears`.
 * Any other `null` — an emptied number input binds one — is dropped, leaving
 * that setting as it is rather than resetting it behind the operator's back. */
export function updateSettings(
  settings: Partial<TenantSettings>,
  clears: readonly (keyof TenantSettings)[] = [],
) {
  return adminApi.PATCH('/api/v1/admin/settings', {
    body: settingsPatchBody(settings, clears) as TenantSettings,
  });
}


/** Loop an OffsetPage-returning endpoint until has_more is false and return
 * every item. Use when the caller wants the full list (no <Pagination> UI).
 * Designed to wrap `adminApi.GET(...)` directly — the `{ data, error }`
 * shape is handled here so 4xx/5xx from the backend surfaces as a thrown
 * Error in the caller's try/catch rather than being silently turned into
 * an empty array. */
export async function fetchAllPages<T>(
  fetchPage: (offset: number, limit: number) => Promise<{
    data?: { items?: T[] | null; has_more?: boolean | null } | null;
    error?: unknown;
  }>,
  pageSize = 500,
): Promise<T[]> {
  const all: T[] = [];
  let offset = 0;
  while (all.length < 200_000) {
    const { data, error } = await fetchPage(offset, pageSize);
    if (error) throw new Error(extractError(error, m.api_err_page()));
    const items = data?.items ?? [];
    all.push(...items);
    if (!data?.has_more || items.length === 0) break;
    offset += items.length;
  }
  if (all.length >= 200_000) {
    console.warn('fetchAllPages: hit 200k safety cap, results may be truncated');
  }
  return all;
}

type ActionImpact = components['schemas']['ActionImpact'];

/** How many downstream routes a delete left pointing at nothing. */
function orphanedRoutes(data: { impact?: ActionImpact | null } | undefined | null): number {
  return data?.impact?.orphaned_routes ?? 0;
}

/** The routes a delete left without a model, in words; nothing when it left none. */
export function orphanedRoutesText(data: { impact?: ActionImpact | null } | undefined | null): string | undefined {
  const count = orphanedRoutes(data);
  if (count === 0) return undefined;
  return m.llm_routes_orphaned_body({ count, providers: (data?.impact?.downstreams ?? []).join(', ') });
}

/** How many keys a member removal revoked. */
export function keysRevoked(data: { impact?: ActionImpact | null } | undefined | null): number {
  return data?.impact?.keys_revoked ?? 0;
}

/** The keys an action revoked, in words; nothing when it revoked none. */
export function revokedKeysText(data: { impact?: ActionImpact | null } | undefined | null): string | undefined {
  const count = keysRevoked(data);
  if (count === 0) return undefined;
  return count === 1 ? m.impact_keys_one() : m.impact_keys_other({ count });
}

/** What a server delete left behind, in words: the routes without a model, then
 *  the keys revoked. `orphaned` says whether a person has something to repair. */
export function serverDeleteText(data: { impact?: ActionImpact | null } | undefined | null): { orphaned: boolean; text: string | undefined } {
  const orphaned = orphanedRoutesText(data);
  const parts = [orphaned, revokedKeysText(data)].filter((part) => part !== undefined);
  return { orphaned: orphaned !== undefined, text: parts.length ? parts.join(' ') : undefined };
}

/** What a reset to the built-ins did, in words; nothing when the answer has no count. */
export function restoredText(data: { impact?: ActionImpact | null } | undefined | null): string | undefined {
  const restored = data?.impact?.builtins_restored ?? data?.impact?.items_restored;
  if (restored == null) return undefined;
  const kept = data?.impact?.custom_preserved ?? 0;
  const parts = [restored === 1 ? m.impact_restored_one() : m.impact_restored_other({ count: restored })];
  if (kept > 0) parts.push(kept === 1 ? m.impact_custom_kept_one() : m.impact_custom_kept_other({ count: kept }));
  return parts.join(' · ');
}
