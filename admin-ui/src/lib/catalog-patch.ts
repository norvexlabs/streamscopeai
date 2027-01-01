/**
 * The PATCH body for a catalog entry edited in the form. Only what the
 * operator changed is sent, so a field nobody touched keeps whatever another
 * writer stored meanwhile.
 *
 * A number emptied in the form is sent as `null`, clearing it back to unknown.
 * A capability box is two-state where the stored value is three-state: ticking
 * one claims `true`; unticking one that was `true` claims `false` — the operator
 * said "no", which an unknown would let another provider's entry overrule. A
 * box left alone sends nothing, so an unknown stays unknown.
 *
 * The price list is one value: it is sent whole when a price changed, and not at
 * all otherwise, so a refresh of the prices made meanwhile is not undone.
 */
import type { components } from './generated/api-types';
import { isModelType, type ModelType } from './model-types';
import { formToRates, ratesSignature, ratesToForm, type Rates, type RatesForm } from './rates';

type CatalogEntry = components['schemas']['CatalogEntry'];
type UpdateCatalogEntry = components['schemas']['UpdateCatalogEntry'];
type CatalogInput = components['schemas']['CatalogInput'];

/** No price on file. Not `null`: an entry owns its prices, it inherits none. */
const NO_RATES: Rates = { currency: 'USD', units: {} };

export const CATALOG_CAPABILITIES = [
  'supports_vision',
  'supports_reasoning',
  'supports_function_calling',
  'supports_caching',
  'supports_audio_input',
  'supports_audio_output',
  'supports_video_input',
  'supports_pdf_input',
  'supports_response_schema',
  'supports_system_messages',
] as const;

const CATALOG_NUMBERS = ['context_window', 'max_output_tokens', 'output_vector_size'] as const;

export type CatalogForm = {
  /** '' = none is stored, or a new entry takes the default. */
  model_type: ModelType | '';
  context_window: number | undefined;
  max_output_tokens: number | undefined;
  output_vector_size: number | undefined;
  rates: RatesForm;
} & Record<(typeof CATALOG_CAPABILITIES)[number], boolean>;

/** A number input left empty (or cleared to 0/NaN) holds no value. */
export function formNumber(v: number | null | undefined): number | null {
  return typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null;
}

/** The form as an entry fills it; `null` for a new one. */
export function catalogForm(entry: CatalogEntry | null): CatalogForm {
  return {
    model_type: isModelType(entry?.model_type) ? entry.model_type : '',
    context_window: entry?.context_window ?? undefined,
    max_output_tokens: entry?.max_output_tokens ?? undefined,
    output_vector_size: entry?.output_vector_size ?? undefined,
    rates: ratesToForm(entry?.rates ?? NO_RATES),
    ...(Object.fromEntries(CATALOG_CAPABILITIES.map((key) => [key, entry?.[key] === true])) as Record<
      (typeof CATALOG_CAPABILITIES)[number],
      boolean
    >),
  };
}

/** What a new entry states: a box left alone says nothing. */
export function newCatalogEntry(form: CatalogForm): CatalogInput {
  const body: CatalogInput = { rates: formToRates(form.rates) ?? NO_RATES };
  if (form.model_type) body.model_type = form.model_type;
  for (const key of CATALOG_NUMBERS) {
    const value = formNumber(form[key]);
    if (value !== null) body[key] = value;
  }
  for (const key of CATALOG_CAPABILITIES) if (form[key]) body[key] = true;
  return body;
}

export function catalogPatch(entry: CatalogEntry, form: CatalogForm): UpdateCatalogEntry {
  const body: UpdateCatalogEntry = {};
  if (form.model_type && form.model_type !== (entry.model_type ?? '')) {
    body.model_type = form.model_type;
  }
  for (const key of CATALOG_NUMBERS) {
    const next = formNumber(form[key]);
    if (next !== (entry[key] ?? null)) body[key] = next;
  }
  for (const key of CATALOG_CAPABILITIES) {
    const was = entry[key] === true;
    if (form[key] !== was) body[key] = form[key];
  }
  const rates = formToRates(form.rates) ?? NO_RATES;
  // Against the stored list as the form states it: one stored without a currency reads as USD.
  if (ratesSignature(rates) !== ratesSignature(formToRates(ratesToForm(entry.rates ?? NO_RATES)))) body.rates = rates;
  return body;
}
