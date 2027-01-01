/**
 * The form of an upstream model, and what a save sends of it.
 *
 * A model states only what differs from its catalog entry and its server. So a new
 * model carries what was filled in, and an edit only what changed: `null` gives a
 * value back to what it inherits, and a field nobody touched is left out, so it is
 * never frozen at what it happened to be.
 */
import { formNumber } from './catalog-patch';
import type { components } from './generated/api-types';
import { isModelType, type ModelType } from './model-types';
import { formToRates, ratesSignature, ratesToForm, type RatesForm } from './rates';

type ModelResponse = components['schemas']['ModelResponse'];
type CreateModelRequest = components['schemas']['CreateModelRequest'];
type UpdateModelRequest = components['schemas']['UpdateModelRequest'];

/** What a model inherits, or sets to on or off: its capabilities and the self-healing. */
const MODEL_SWITCHES = [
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
  'healing_enabled',
] as const;
export type ModelSwitch = (typeof MODEL_SWITCHES)[number];

const MODEL_NUMBERS = ['context_window', 'max_output_tokens'] as const;

export interface ModelForm {
  upstream_model: string;
  context_window?: number;
  max_output_tokens?: number;
  /** '' = the server's. */
  upstream_api_format: string;
  /** '' = none is stored, or a new model takes its catalog entry's. */
  model_type: ModelType | '';
  enabled: boolean;
  /** The entry chosen by a person; '' = matched by the model's name. */
  catalog_model_id: string;
  /** '' = inherited, 'true' / 'false' = set here. */
  switches: Record<ModelSwitch, string>;
  rates: RatesForm;
}

const toChoice = (stored: boolean | null | undefined): string => (stored == null ? '' : String(stored));
const fromChoice = (choice: string): boolean | null => (choice === '' ? null : choice === 'true');

/** The form as the model's own values fill it, never the inherited ones. */
export function modelForm(model: ModelResponse | null): ModelForm {
  return {
    upstream_model: model?.upstream_model ?? '',
    context_window: model?.context_window ?? undefined,
    max_output_tokens: model?.max_output_tokens ?? undefined,
    upstream_api_format: model?.own_api_format ?? '',
    model_type: isModelType(model?.model_type) ? model.model_type : '',
    enabled: model?.enabled ?? true,
    catalog_model_id: model?.catalog_model_id ?? '',
    switches: Object.fromEntries(MODEL_SWITCHES.map((key) => [key, toChoice(model?.[key])])) as Record<ModelSwitch, string>,
    rates: ratesToForm(model?.rates, model?.resolved_rates?.currency),
  };
}

export function newModel(form: ModelForm): CreateModelRequest {
  const body: CreateModelRequest = { upstream_model: form.upstream_model.trim() };
  for (const key of MODEL_NUMBERS) {
    const value = formNumber(form[key]);
    if (value !== null) body[key] = value;
  }
  if (form.upstream_api_format) body.upstream_api_format = form.upstream_api_format;
  if (form.model_type) body.model_type = form.model_type;
  if (form.catalog_model_id) body.catalog_model_id = form.catalog_model_id;
  for (const key of MODEL_SWITCHES) {
    const value = fromChoice(form.switches[key]);
    if (value !== null) body[key] = value;
  }
  const rates = formToRates(form.rates);
  if (rates) body.rates = rates;
  return body;
}

export function modelPatch(model: ModelResponse, form: ModelForm): UpdateModelRequest {
  const body: UpdateModelRequest = {};
  for (const key of MODEL_NUMBERS) {
    const next = formNumber(form[key]);
    if (next !== (model[key] ?? null)) body[key] = next;
  }
  const format = form.upstream_api_format || null;
  if (format !== (model.own_api_format ?? null)) body.upstream_api_format = format;
  // A type is never cleared: '' is a model that has none stored.
  if (form.model_type && form.model_type !== model.model_type) body.model_type = form.model_type;
  if (form.enabled !== model.enabled) body.enabled = form.enabled;
  const link = form.catalog_model_id || null;
  if (link !== (model.catalog_model_id ?? null)) body.catalog_model_id = link;
  for (const key of MODEL_SWITCHES) {
    const next = fromChoice(form.switches[key]);
    if (next !== (model[key] ?? null)) body[key] = next;
  }
  // One provider's prices in one currency: kept, changed or given back whole.
  const rates = formToRates(form.rates);
  if (ratesSignature(rates) !== ratesSignature(formToRates(ratesToForm(model.rates)))) body.rates = rates;
  return body;
}
