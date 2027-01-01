// The settings of the built-in web tools: the API's answer as a form's values,
// and what changed in the form as the API's patch.
import type { components } from '#lib/generated/api-types.js';

type Stored = components['schemas']['WebSettingsResponse'];
type Patch = components['schemas']['UpdateWebSettingsRequest'];

/** An unset backend, endpoint or market is `''`. The key is written, never read. */
export type WebSettingsValues =
  & Pick<Stored, 'max_results' | 'fetch_max_bytes' | 'fetch_max_content_chars' | 'audit_provider_response_max_kb'
    | 'substitution_max_iterations' | 'substitution_max_parallel' | 'substitution_round_max_bytes' | 'substitution_history_max_bytes'>
  & {
    backend: NonNullable<Stored['backend']> | '';
    endpoint: string;
    market: NonNullable<Stored['market']> | '';
    credential: string;
    destination_lists: NonNullable<Patch['destination_lists']>;
  };

export function webSettingsValues(s: Stored): WebSettingsValues {
  return {
    backend: s.backend ?? '',
    endpoint: s.endpoint ?? '',
    market: s.market ?? '',
    credential: '',
    max_results: s.max_results,
    fetch_max_bytes: s.fetch_max_bytes,
    fetch_max_content_chars: s.fetch_max_content_chars,
    audit_provider_response_max_kb: s.audit_provider_response_max_kb,
    substitution_max_iterations: s.substitution_max_iterations,
    substitution_max_parallel: s.substitution_max_parallel,
    substitution_round_max_bytes: s.substitution_round_max_bytes,
    substitution_history_max_bytes: s.substitution_history_max_bytes,
    destination_lists: s.destination_lists.map(({ list_id, mode }) => ({ list_id, mode })),
  };
}

/** The patch of what changed (`changes`) in a form that now holds `now`. A key is
 *  sent only when typed; leaving Staan removes the stored one (`hasKey`). */
export function webSettingsPatch(changes: Partial<WebSettingsValues>, now: WebSettingsValues, hasKey: boolean): Patch {
  const { backend, endpoint, market, credential, ...rest } = changes;
  const patch: Patch = { ...rest };
  if (backend !== undefined) patch.backend = backend || null;
  // Only SearXNG has an address: what was typed for it is dropped with it.
  if (endpoint !== undefined && now.backend === 'searxng') patch.endpoint = endpoint.trim() || null;
  if (market !== undefined) patch.market = market || null;
  if (now.backend === 'staan') {
    if (credential?.trim()) patch.credential = credential.trim();
  } else if (backend !== undefined && hasKey) {
    patch.credential = '';
  }
  return patch;
}
