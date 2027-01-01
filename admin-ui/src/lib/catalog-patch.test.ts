import { describe, expect, it } from 'vitest';
import { CATALOG_CAPABILITIES, catalogForm, catalogPatch, newCatalogEntry } from './catalog-patch';
import type { components } from './generated/api-types';

type CatalogEntry = components['schemas']['CatalogEntry'];

const caps = (v: boolean | null) =>
  Object.fromEntries(CATALOG_CAPABILITIES.map((k) => [k, v])) as Record<(typeof CATALOG_CAPABILITIES)[number], boolean | null>;

const entry = {
  id: 'e1',
  provider: 'openai',
  model: 'm',
  model_type: 'text',
  context_window: 8192,
  max_output_tokens: null,
  output_vector_size: null,
  ...caps(null),
  supports_vision: true,
  supports_reasoning: false,
  rates: { currency: 'EUR', units: { input_token: 3, output_token: 15 } },
} as unknown as CatalogEntry;

const untouched = () => catalogForm(entry);

describe('catalogPatch', () => {
  it('sends nothing for a form nobody changed', () => {
    expect(catalogPatch(entry, untouched())).toEqual({});
  });

  it('clears an emptied number and sets a new one', () => {
    const form = { ...untouched(), context_window: undefined, max_output_tokens: 4096 };
    expect(catalogPatch(entry, form)).toEqual({ context_window: null, max_output_tokens: 4096 });
  });

  it('treats 0 as empty, so an emptied field never stores 0', () => {
    expect(catalogPatch(entry, { ...untouched(), context_window: 0 })).toEqual({ context_window: null });
  });

  it('claims false when a ticked box is unticked, and true when an unknown one is ticked', () => {
    const form = { ...untouched(), supports_vision: false, supports_caching: true };
    expect(catalogPatch(entry, form)).toEqual({ supports_vision: false, supports_caching: true });
  });

  it('leaves a stored false or unknown alone when its box stays unticked', () => {
    const body = catalogPatch(entry, untouched());
    expect(body).not.toHaveProperty('supports_reasoning');
    expect(body).not.toHaveProperty('supports_caching');
  });

  it('never clears the model type', () => {
    expect(catalogPatch(entry, { ...untouched(), model_type: '' })).toEqual({});
    expect(catalogPatch(entry, { ...untouched(), model_type: 'embedding' })).toEqual({ model_type: 'embedding' });
  });

  it('leaves the prices out when none changed, and sends the whole list when one did', () => {
    expect(catalogPatch(entry, untouched())).not.toHaveProperty('rates');
    const form = untouched();
    form.rates.units.input_token = 4;
    const body = catalogPatch(entry, form);
    expect(Object.keys(body)).toEqual(['rates']);
    expect(body.rates).toMatchObject({ currency: 'EUR', units: { input_token: 4, output_token: 15 } });
  });

  it('sends nothing for an entry that has no type and no price', () => {
    const bare = { ...entry, model_type: null, rates: { units: {} } } as unknown as CatalogEntry;
    expect(catalogForm(bare).model_type).toBe('');
    expect(catalogPatch(bare, catalogForm(bare))).toEqual({});
  });
});

describe('newCatalogEntry', () => {
  it('states only what was filled in', () => {
    const body = newCatalogEntry({ ...catalogForm(null), context_window: 8192, supports_vision: true });
    expect(body).toMatchObject({ context_window: 8192, supports_vision: true, rates: { units: {} } });
    expect(Object.keys(body).sort()).toEqual(['context_window', 'rates', 'supports_vision']);
  });
});
