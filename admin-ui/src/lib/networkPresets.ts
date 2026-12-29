/**
 * A Portal & clients profile's network presets as the console edits them:
 * each a name and its profile document as JSON text. The server checks the
 * names and the documents (lists, bases, entries); here only that each
 * document is a JSON object.
 */
import type { components } from '#lib/generated/api-types.js';
import { m } from '#lib/paraglide/messages.js';

type Preset = components['schemas']['Preset'];
type ProfileDocument = components['schemas']['ProfileDocument'];

export interface PresetDraft {
  name: string;
  /** The document, as JSON. */
  text: string;
}

/** The drafts of stored presets, each document indented. */
export function draftsOf(presets: Preset[]): PresetDraft[] {
  return presets.map((p) => ({ name: p.name, text: JSON.stringify(p.document, null, 2) }));
}

function isObject(v: unknown): v is ProfileDocument {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The presets the drafts spell — names trimmed, an empty document `{}` —
 *  or what is wrong with the first draft whose document is not a JSON
 *  object. */
export function presetsOf(drafts: PresetDraft[]): { presets: Preset[] } | { error: string } {
  const presets: Preset[] = [];
  for (const [i, d] of drafts.entries()) {
    const name = d.name.trim();
    const shown = name || m.network_preset_unnamed({ number: i + 1 });
    let doc: unknown;
    try {
      doc = JSON.parse(d.text.trim() || '{}');
    } catch {
      return { error: m.network_preset_not_json({ name: shown }) };
    }
    if (!isObject(doc)) return { error: m.network_preset_not_object({ name: shown, shape: '{…}' }) };
    presets.push({ name, document: doc });
  }
  return { presets };
}
