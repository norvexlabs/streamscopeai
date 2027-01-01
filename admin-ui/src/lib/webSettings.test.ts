import { describe, expect, it } from 'vitest';
import { webSettingsPatch, webSettingsValues, type WebSettingsValues } from './webSettings.js';

const stored = webSettingsValues({
  backend: 'staan', has_credential: true, destination_lists: [{ list_id: 'a', name: 'A', mode: 'allow' }],
  fetch_provider: 'builtin', max_results: 7, fetch_max_bytes: 2048, fetch_max_content_chars: 1000,
  audit_provider_response_max_kb: 1, substitution_max_iterations: 2, substitution_max_parallel: 3,
  substitution_round_max_bytes: 65536, substitution_history_max_bytes: 65536,
});
const patch = (changes: Partial<WebSettingsValues>, hasKey = true) => webSettingsPatch(changes, { ...stored, ...changes }, hasKey);

describe('the web settings', () => {
  it('shows what is stored, never the key', () => {
    expect(stored).toMatchObject({ backend: 'staan', endpoint: '', market: '', credential: '', max_results: 7 });
    expect(stored.destination_lists).toEqual([{ list_id: 'a', mode: 'allow' }]);
  });

  it('sends only what changed', () => {
    expect(patch({ max_results: 9 })).toEqual({ max_results: 9 });
    expect(patch({ market: '' })).toEqual({ market: null });
  });

  it('removes the key with Staan, and only then', () => {
    expect(patch({ backend: '' })).toEqual({ backend: null, credential: '' });
    expect(patch({ backend: '' }, false)).toEqual({ backend: null });
    expect(patch({ credential: ' stn_1 ' })).toEqual({ credential: 'stn_1' });
    expect(patch({ credential: '  ' })).toEqual({});
  });

  it('sends an address for SearXNG alone', () => {
    expect(patch({ backend: 'searxng', endpoint: ' https://s.example/ ' }, false)).toEqual({ backend: 'searxng', endpoint: 'https://s.example/' });
    expect(patch({ endpoint: 'https://s.example/' })).toEqual({});
  });
});
