// The preset editor's form ↔ settings mapping. The parameters, their fields
// and each field's kind come from the gateway (`preset-parameters`); this
// module only moves values between a stored settings object and the form's
// text inputs. What a parameter BECOMES on a request is the gateway's to say
// (the preview action), never decided here.

import type { components } from '#lib/generated/api-types.js';
import { m } from '#lib/paraglide/messages.js';

export type PresetParameter = components['schemas']['PresetParameter'];
type FieldKind = components['schemas']['FieldKind'];

/** The form's text value per field path ('' = not stated). */
export type FieldValues = Record<string, string>;

type Json = Record<string, unknown>;

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

/** A deep copy of a JSON object. Settings may arrive as reactive state, which
 *  `structuredClone` refuses; a preset is plain JSON, so a JSON round-trip is
 *  exact. */
function jsonCopy(obj: Json): Json {
  return JSON.parse(JSON.stringify(obj)) as Json;
}

/** The value at a dotted `path`, if every level is an object. */
export function getPath(obj: Json, path: string): unknown {
  let cur: unknown = obj;
  for (const seg of path.split('.')) {
    if (!isObject(cur)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

/** Write `value` at a dotted `path`, creating object levels. */
export function setPath(obj: Json, path: string, value: unknown): void {
  const segs = path.split('.');
  let cur = obj;
  for (const seg of segs.slice(0, -1)) {
    if (!isObject(cur[seg])) cur[seg] = {};
    cur = cur[seg] as Json;
  }
  cur[segs[segs.length - 1]] = value;
}

/** Remove the field at a dotted `path`, then every parent left empty. */
export function deletePath(obj: Json, path: string): void {
  const segs = path.split('.');
  const go = (cur: Json, i: number): void => {
    const seg = segs[i];
    if (i === segs.length - 1) {
      delete cur[seg];
      return;
    }
    const child = cur[seg];
    if (!isObject(child)) return;
    go(child, i + 1);
    if (Object.keys(child).length === 0) delete cur[seg];
  };
  go(obj, 0);
}

function toText(v: unknown): string {
  if (v === undefined || v === null) return '';
  return typeof v === 'string' ? v : JSON.stringify(v);
}

/**
 * Split stored settings into the form's field values and the extras outside
 * every parameter field (shown in the Advanced editor, kept as written).
 */
export function draftFromSettings(params: PresetParameter[], settings: Json): { values: FieldValues; extras: Json } {
  const extras = jsonCopy(settings);
  const values: FieldValues = {};
  for (const p of params) {
    for (const f of p.fields) {
      values[f.path] = toText(getPath(settings, f.path));
      deletePath(extras, f.path);
    }
  }
  return { values, extras };
}

/** One form value as its field's JSON value, or an error naming the field. */
function parseValue(path: string, kind: FieldKind, text: string): { value: unknown } | { error: string } {
  const t = text.trim();
  switch (kind.type) {
    case 'number': {
      const n = Number(t);
      return Number.isFinite(n) ? { value: n } : { error: m.llm_preset_err_number({ field: path }) };
    }
    case 'integer': {
      const n = Number(t);
      return Number.isInteger(n) ? { value: n } : { error: m.llm_preset_err_integer({ field: path }) };
    }
    case 'boolean':
      return t === 'true' ? { value: true } : t === 'false' ? { value: false } : { error: m.llm_preset_err_boolean({ field: path }) };
    case 'choice':
      return { value: t };
  }
  return { error: m.llm_preset_err_kind({ field: path }) };
}

/**
 * The settings object the form states: the extras with every non-empty field
 * written at its path. A field also present in the extras is refused, so a
 * value is never stated twice.
 */
export function settingsFromDraft(
  params: PresetParameter[],
  values: FieldValues,
  extras: Json,
): { settings: Json } | { error: string } {
  const settings = jsonCopy(extras);
  for (const p of params) {
    for (const f of p.fields) {
      if (getPath(extras, f.path) !== undefined) {
        return { error: m.llm_preset_err_twice({ field: f.path, knob: p.knob }) };
      }
      const text = values[f.path] ?? '';
      if (text.trim() === '') continue;
      const parsed = parseValue(f.path, f.kind, text);
      if ('error' in parsed) return parsed;
      setPath(settings, f.path, parsed.value);
    }
  }
  return { settings };
}
