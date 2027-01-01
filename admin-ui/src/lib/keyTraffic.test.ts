import { describe, expect, it } from 'vitest';
import { totalTraffic } from './keyTraffic.js';

const used = (requests: number, amount: number, currency = 'USD') => ({ usage: { requests, spend: { currency, amount } } });

describe('totalTraffic', () => {
  it('adds the keys', () => {
    expect(totalTraffic([used(2, 1.5), used(3, 0.5)])).toEqual({ requests: 5, spend: { currency: 'USD', amount: 2 } });
  });

  it('never adds two currencies, whatever comes after', () => {
    expect(totalTraffic([used(1, 1), used(1, 1, 'EUR'), used(1, 1)])).toEqual({ requests: 3, spend: null });
    expect(totalTraffic([used(1, 1), { usage: { requests: 1, spend: null } }])).toEqual({ requests: 2, spend: null });
  });

  it('says nothing of keys read without their usage', () => {
    expect(totalTraffic([])).toBeNull();
    expect(totalTraffic([{ usage: undefined }])).toBeNull();
  });
});
