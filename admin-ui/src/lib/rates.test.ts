import { describe, expect, it } from 'vitest';
import { formToRates, ratesSignature, ratesToForm, type Rates } from './rates';

const rates: Rates = {
  currency: 'USD',
  units: { input_token: 4, output_token: 20, web_search_request: 0.01 },
  modifiers: { speed_fast: 2, inference_geo_us: 1.1 },
};

describe('a price list through the editor', () => {
  it('keeps its token price multipliers', () => {
    expect(formToRates(ratesToForm(rates))).toEqual(rates);
  });

  it('drops a multiplier left blank, so the condition is unpriced', () => {
    const form = ratesToForm(rates);
    form.modifiers.speed_fast = undefined;
    expect(formToRates(form)?.modifiers).toEqual({ inference_geo_us: 1.1 });
  });

  it('counts an edited multiplier as a change, and an untouched one as none', () => {
    expect(ratesSignature(formToRates(ratesToForm(rates)))).toBe(ratesSignature(rates));
    const form = ratesToForm(rates);
    form.modifiers.inference_geo_us = 1.2;
    expect(ratesSignature(formToRates(form))).not.toBe(ratesSignature(rates));
  });

  it('reads a list with no multipliers as having none', () => {
    const plain: Rates = { currency: 'USD', units: { input_token: 1 } };
    expect(formToRates(ratesToForm(plain))).toEqual({ ...plain, modifiers: {} });
    expect(ratesSignature({ ...plain, modifiers: {} })).toBe(ratesSignature(plain));
  });
});
