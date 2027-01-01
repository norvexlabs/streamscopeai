import { describe, expect, it } from 'vitest';
import type { components } from './generated/api-types';
import { modelForm, modelPatch, newModel } from './model-form';

type ModelResponse = components['schemas']['ModelResponse'];

const model = {
  id: 'm1',
  upstream_model: 'gpt-x',
  context_window: 8192,
  max_output_tokens: null,
  own_api_format: 'responses',
  model_type: 'text',
  enabled: true,
  catalog_model_id: 'c1',
  supports_vision: true,
  supports_reasoning: null,
  healing_enabled: false,
  rates: { currency: 'EUR', units: { input_token: 3 } },
  resolved_rates: { currency: 'EUR', units: { input_token: 3 } },
} as unknown as ModelResponse;

describe('modelPatch', () => {
  it('sends nothing for a form nobody changed', () => {
    expect(modelPatch(model, modelForm(model))).toEqual({});
  });

  it('gives a value back to what it inherits with null', () => {
    const form = modelForm(model);
    form.context_window = undefined;
    form.upstream_api_format = '';
    form.catalog_model_id = '';
    form.switches.supports_vision = '';
    form.switches.healing_enabled = '';
    form.rates.overriding = false;
    expect(modelPatch(model, form)).toEqual({
      context_window: null,
      upstream_api_format: null,
      catalog_model_id: null,
      supports_vision: null,
      healing_enabled: null,
      rates: null,
    });
  });

  it('tells off from inherited', () => {
    const form = modelForm(model);
    form.switches.supports_reasoning = 'false';
    expect(modelPatch(model, form)).toEqual({ supports_reasoning: false });
  });

  it('reads 0 as empty', () => {
    const form = modelForm(model);
    form.context_window = 0;
    form.max_output_tokens = 0;
    expect(modelPatch(model, form)).toEqual({ context_window: null });
  });

  it('never clears the type, and leaves one that is not stored alone', () => {
    const form = modelForm({ ...model, model_type: null });
    expect(form.model_type).toBe('');
    expect(modelPatch({ ...model, model_type: null }, form)).toEqual({});
    expect(modelPatch(model, { ...modelForm(model), model_type: 'rerank' })).toEqual({ model_type: 'rerank' });
  });
});

describe('newModel', () => {
  it('states only what was filled in', () => {
    expect(newModel({ ...modelForm(null), upstream_model: ' a ' })).toEqual({ upstream_model: 'a' });
  });

  it('carries what was set, an explicit off included', () => {
    const form = { ...modelForm(null), upstream_model: 'a', context_window: 4096, model_type: 'embedding' as const };
    form.switches.supports_caching = 'false';
    expect(newModel(form)).toEqual({ upstream_model: 'a', context_window: 4096, model_type: 'embedding', supports_caching: false });
  });
});
