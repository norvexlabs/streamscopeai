import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { formatAge, formatAmount, formatBytes, formatDateTime, formatDecimal, formatDuration, formatNumber, formatPercent, formatUtcMonthDay, withUnit, formatTimeAgo, formatCost, formatKeyLabel, formatPrice, formatShare, formatSpend, formatTimeSpan, formatCount,
  formatRate, formatTokens } from '#lib/formatters.js';
import { setAccountingCurrency } from '#lib/currency.svelte.js';
import { overwriteGetLocale } from '#lib/paraglide/runtime.js';

/**
 * The money formatters are the last step between a figure the gateway billed
 * and the number an operator reads, and their bands are where that reading goes
 * wrong quietly. Two classes have already shipped on the Rust side of the same
 * semantics — a sub-cent charge rounding to zero, and a free rate being
 * indistinguishable from an unknown one — so the boundaries are asserted on
 * BOTH sides here rather than at a single happy value.
 *
 * Locale is left at the default (`en`) but in the last block, which holds what
 * this module itself writes in French: the comma, the units, the symbol after
 * the amount.
 */

describe('formatCost', () => {
	beforeEach(() => setAccountingCurrency('USD'));

	it('renders an absent figure as missing, not as zero', () => {
		// The distinction that matters: no data vs a real charge of nothing.
		expect(formatCost(null)).toBe('--');
		expect(formatCost(undefined)).toBe('--');
		expect(formatCost(0)).toBe('$0.00');
	});

	it('collapses a sub-cent charge rather than rounding it away', () => {
		expect(formatCost(0.0001)).toBe('<$0.01');
		expect(formatCost(0.009999)).toBe('<$0.01');
	});

	it('pins the sub-cent boundary on both sides', () => {
		expect(formatCost(0.00999)).toBe('<$0.01');
		expect(formatCost(0.01)).toBe('$0.01');
	});

	it('pins the two-decimal / thousands boundary on both sides', () => {
		expect(formatCost(100)).toBe('$100.00');
		expect(formatCost(999.99)).toBe('$999.99');
		expect(formatCost(999.996)).toBe('$1.0K');
		expect(formatCost(1000)).toBe('$1.0K');
	});

	it('pins the one-decimal / no-decimal boundary on both sides', () => {
		expect(formatCost(9999)).toBe('$10.0K');
		expect(formatCost(10_000)).toBe('$10K');
	});

	it('signs a negative before banding it', () => {
		// Cache net savings legitimately goes negative; without sign handling
		// before the magnitude bands, a -$3.47 loss reads as "<$0.01".
		expect(formatCost(-3.47)).toBe('-$3.47');
		expect(formatCost(-0.001)).toBe('-<$0.01');
		expect(formatCost(-250)).toBe('-$250.00');
		expect(formatCost(-2500)).toBe('-$2.5K');
	});

	it('renders a figure in the currency it was stated in, not the tenant default', () => {
		expect(formatCost(12.5, 'EUR')).toBe('€12.50');
		expect(formatCost(12.5, 'USD')).toBe('$12.50');
	});

	it('separates an alphabetic code from the amount with a NON-BREAKING space', () => {
		// `CHF\u00a012.50`, not `CHF12.50` — a glyph sits flush, a code does not,
		// and the separator is U+00A0 so the code never wraps away from its
		// amount in a narrow table cell. Spelled as an escape because the two
		// spaces are indistinguishable in source and a plain one would be a
		// silent regression.
		expect(formatCost(12.5, 'CHF')).toBe('CHF\u00a012.50');
	});

	it('falls back to the code itself for a currency the runtime cannot name', () => {
		// An invalid code must never take down a whole table of figures.
		expect(formatCost(12.5, 'ZZZ')).toBe('ZZZ\u00a012.50');
	});

	it('defaults to the tenant accounting currency when none is given', () => {
		setAccountingCurrency('GBP');
		expect(formatCost(12.5)).toBe('£12.50');
	});
});

describe('formatSpend', () => {
	beforeEach(() => setAccountingCurrency('USD'));

	it('states a figure in its own currency, not the accounting one', () => {
		expect(formatSpend({ amount: 1.5, currency: 'EUR' })).toBe(formatCost(1.5, 'EUR'));
	});

	it('names an absent figure with the label it is given, and "mixed" by default', () => {
		// A session's spend can be absent for more than a currency change, so its
		// caller passes a neutral label; the default must stay the window's own.
		expect(formatSpend(null)).toBe('mixed');
		expect(formatSpend(undefined, () => 'no single figure')).toBe('no single figure');
		expect(formatSpend({ amount: 0, currency: 'EUR' }, () => 'no single figure')).toBe(formatCost(0, 'EUR'));
	});
});

describe('formatAmount', () => {
	beforeEach(() => setAccountingCurrency('USD'));

	it('never collapses to a sub-cent band — it is compared against a cap', () => {
		expect(formatAmount(0.0001)).toBe('$0.00');
		expect(formatAmount(12_345.67)).toBe('$12345.67');
	});

	it('renders an absent figure as missing', () => {
		expect(formatAmount(null)).toBe('--');
	});

	it('signs a negative', () => {
		expect(formatAmount(-12.5)).toBe('-$12.50');
	});
});

describe('formatPrice', () => {
	beforeEach(() => setAccountingCurrency('USD'));

	it('keeps precision below a cent instead of collapsing it', () => {
		// A rate table's whole job is the small number.
		expect(formatPrice(0.006)).toBe('$0.0060');
		expect(formatPrice(0)).toBe('$0.00');
	});

	it('pins both band boundaries', () => {
		expect(formatPrice(0.0099)).toBe('$0.0099');
		expect(formatPrice(0.01)).toBe('$0.010');
		expect(formatPrice(0.999)).toBe('$0.999');
		expect(formatPrice(1)).toBe('$1.00');
	});

	it('renders an absent price as missing', () => {
		expect(formatPrice(null)).toBe('--');
	});
});

describe('formatShare', () => {
  it('states a share at one decimal', () => {
    expect(formatShare(1, 8)).toBe('12.5%');
    expect(formatShare(0, 8)).toBe('0.0%');
    expect(formatShare(8, 8)).toBe('100.0%');
  });

  it('never rounds a real share down to nothing', () => {
    expect(formatShare(1, 10_000)).toBe('<0.1%');
    expect(formatShare(1, 1000)).toBe('0.1%');
  });

  it('has no share of nothing', () => {
    expect(formatShare(0, 0)).toBe('--');
    expect(formatShare(3, 0)).toBe('--');
  });
});

describe('formatAge', () => {
  // A headline figure: a number and a unit, never an "ago" sentence. Time is
  // frozen so a boundary case cannot drift across its band on a slow worker.
  const NOW = new Date('2026-09-30T12:00:00Z').getTime();
  const ago = (secs: number) => new Date(NOW - secs * 1000).toISOString();
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
  });
  afterEach(() => vi.useRealTimers());

  it('is "--" with no timestamp or one that does not parse', () => {
    expect(formatAge(null)).toBe('--');
    expect(formatAge(undefined)).toBe('--');
    expect(formatAge('garbage')).toBe('--');
    expect(formatTimeAgo('garbage')).toBe('--');
  });

  it('bands on both sides of every unit boundary', () => {
    expect(formatAge(ago(59))).toBe('now');
    expect(formatAge(ago(60))).toBe('1m');
    expect(formatAge(ago(59 * 60 + 29))).toBe('59m');
    expect(formatAge(ago(59 * 60 + 30))).toBe('1h');
    expect(formatAge(ago(23 * 3600 + 29 * 60))).toBe('23h');
    expect(formatAge(ago(23 * 3600 + 30 * 60))).toBe('1d');
    expect(formatAge(ago(45 * 86400))).toBe('45d');
  });

  it('rounds each unit from the raw age, never from a rounded smaller unit', () => {
    // 1h29m30s is 1.49 h: a minutes-then-hours cascade (90 min → 2 h) overstates it.
    expect(formatAge(ago(3600 + 29 * 60 + 30))).toBe('1h');
    expect(formatAge(ago(3600 + 30 * 60))).toBe('2h');
    // 1d11h30m is 1.48 d.
    expect(formatAge(ago(86400 + 11 * 3600 + 30 * 60))).toBe('1d');
  });

  it('reads a future timestamp (clock skew) as now, never a negative age', () => {
    expect(formatAge(ago(-3600))).toBe('now');
  });

  it('names the same instant as the phrase beside it — same unit, same rounding', () => {
    // 100 min is "2 hr. ago", so the figure is 2h, never a floored 1h.
    const pairs: [number, string, string][] = [
      [100 * 60, '2h', '2 hr. ago'],
      [36 * 3600, '2d', '2 days ago'],
      [5 * 60 + 40, '6m', '6 min. ago'],
    ];
    for (const [secs, figure, phrase] of pairs) {
      expect(formatAge(ago(secs))).toBe(figure);
      expect(formatTimeAgo(ago(secs))).toBe(phrase);
    }
  });

  it('keeps the phrase directional for a future instant, rounded like a past one', () => {
    expect(formatTimeAgo(ago(-3 * 86400))).toBe('in 3 days');
    // 45 days is 1.5 months either way: both round the magnitude up.
    expect(formatTimeAgo(ago(45 * 86400))).toBe('2 mo. ago');
    expect(formatTimeAgo(ago(-45 * 86400))).toBe('in 2 mo.');
  });

  it('is never a sentence', () => {
    for (const secs of [0, 90, 5000, 200000, 5000000]) {
      expect(formatAge(ago(secs))).not.toMatch(/ago|in /);
    }
  });
});

describe('formatKeyLabel', () => {
  it('a_key_is_named_by_its_name_else_its_prefix', () => {
    expect(formatKeyLabel('ci', 'sk-abc')).toBe('ci');
    expect(formatKeyLabel(null, 'sk-abc')).toBe('sk-abc…');
    expect(formatKeyLabel('', 'sk-abc')).toBe('sk-abc…');
    expect(formatKeyLabel(null, null)).toBe('');
  });
});

describe('formatTimeSpan', () => {
  const now = new Date('2026-12-07T18:00:00Z');
  const span = (a: string, b: string) => formatTimeSpan(a, b, now, 'UTC');

  it('states a day once when the span lies within it', () => {
    const s = span('2026-12-07T14:02:00Z', '2026-12-07T15:40:00Z');
    expect(s.match(/Dec 7/g)).toHaveLength(1);
    expect(s).toContain('2:02');
    expect(s).toContain('3:40');
    expect(s).not.toContain('2026');
  });

  it('states both days when the span crosses midnight', () => {
    const s = span('2026-12-07T23:50:00Z', '2026-12-08T00:10:00Z');
    expect(s).toContain('Dec 7');
    expect(s).toContain('Dec 8');
  });

  it('states the year only outside the current one', () => {
    expect(span('2025-12-30T10:00:00Z', '2025-12-30T11:00:00Z')).toContain('2025');
    expect(span('2025-12-31T23:00:00Z', '2026-01-01T01:00:00Z')).toContain('2025');
    expect(span('2026-01-01T10:00:00Z', '2026-01-01T11:00:00Z')).not.toContain('2026');
  });

  it('gives the start alone when there is no span', () => {
    const at = span('2026-12-07T14:02:00Z', '2026-12-07T14:02:00Z');
    expect(at).toContain('2:02');
    expect(at).not.toMatch(/[–-]/);
    expect(span('2026-12-07T14:02:00Z', '2026-12-07T14:00:00Z')).toBe(at);
  });
});

describe('large values', () => {
	it('change unit instead of growing digits', () => {
		expect(formatCost(999_499)).toBe('$999K');
		expect(formatCost(999_500)).toBe('$1.0M');
		expect(formatCost(7_360_000)).toBe('$7.4M');
		expect(formatTokens(999_900_000)).toBe('999.9M');
		expect(formatTokens(39_200_000_000)).toBe('39.2B');
		expect(formatCount(2_000_000_000)).toBe('2.0B');
	});
});


describe('formatRate', () => {
  it('keeps three digits, and whole numbers from a thousand', () => {
    expect([0, 0.0123, 23.535, 999.4, 1234.5, 25_400].map(formatRate)).toEqual(['0', '0.012', '23.5', '999', '1,235', '25.4K']);
    expect(formatRate(null)).toBe('--');
  });
});

describe('formatDateTime', () => {
	const now = new Date(2026, 5, 1);
	it('states the year of a date of another year only', () => {
		expect(formatDateTime(new Date(2026, 0, 2, 9, 5).toISOString(), now)).not.toContain('2026');
		expect(formatDateTime(new Date(2025, 11, 31, 9, 5).toISOString(), now)).toContain('2025');
		expect(formatDateTime(null, now)).toBe('--');
	});
});

describe('units and counts in English', () => {
	it('keep the figure and its unit together', () => {
		expect([0, 320, 2400, 90_000].map(formatDuration)).toEqual(['0ms', '320ms', '2.4s', '1.5min']);
		expect([256, 1229, 4.5 * 1024 ** 2, 1.1 * 1024 ** 3].map(formatBytes)).toEqual(['256B', '1.2KB', '4.5MB', '1.1GB']);
		expect([formatPercent(12.5), formatPercent(40, 0), formatDecimal(0.25, 2), withUnit(5, 'h')]).toEqual(['12.5%', '40%', '0.25', '5h']);
	});

	it('state a count in full, whatever its size', () => {
		expect([0, 999, 1_234_567].map(formatNumber)).toEqual(['0', '999', '1,234,567']);
		expect([formatNumber(null), formatNumber(undefined)]).toEqual(['--', '--']);
	});
});

describe('formatUtcMonthDay', () => {
	it('names the UTC day of both ends of a period, whatever the time zone', () => {
		expect(['2026-12-01T00:00:00.000Z', '2026-12-07T23:59:59.999Z'].map(formatUtcMonthDay)).toEqual(['Dec 1', 'Dec 7']);
	});
});

describe('in French', () => {
	beforeEach(() => {
		setAccountingCurrency('EUR');
		overwriteGetLocale(() => 'fr');
	});
	afterEach(() => overwriteGetLocale(() => 'en'));

	it('a duration has a decimal comma and a no-break space before its unit', () => {
		expect([0, 320, 2400, 90_000].map(formatDuration)).toEqual(['0\u00a0ms', '320\u00a0ms', '2,4\u00a0s', '1,5\u00a0min']);
	});

	it('a count is scaled by k, M and Md', () => {
		expect([842, 12_400, 1_200_000, 1_200_000_000].map(formatTokens)).toEqual(['842', '12,4\u00a0k', '1,2\u00a0M', '1,2\u00a0Md']);
		expect([42, 12_400, 3_500_000, 2_000_000_000].map(formatCount)).toEqual(['42', '12,4\u00a0k', '3,5\u00a0M', '2,0\u00a0Md']);
		expect([23.535, 25_400].map(formatRate)).toEqual(['23,5', '25,4\u00a0k']);
	});

	it('a count in full is grouped by spaces, never by commas', () => {
		// Which space is the runtime's to say (U+202F today).
		expect(formatNumber(1_234_567)).toMatch(/^1\s234\s567$/);
		expect(formatNumber(999)).toBe('999');
		expect(formatNumber(null)).toBe('--');
	});

	it('a size is in octets', () => {
		expect([256, 1229, 4.5 * 1024 ** 2, 1.1 * 1024 ** 3].map(formatBytes)).toEqual(['256\u00a0o', '1,2\u00a0Ko', '4,5\u00a0Mo', '1,1\u00a0Go']);
	});

	it('a share has a no-break space before its sign', () => {
		expect([formatShare(1, 8), formatShare(1, 10_000), formatShare(0, 0)]).toEqual(['12,5\u00a0%', '<\u00a00,1\u00a0%', '--']);
		expect(formatPercent(40, 0)).toBe('40\u00a0%');
	});

	it('money has its symbol after the amount', () => {
		expect([formatCost(12.5), formatCost(12.5, 'USD'), formatCost(12.5, 'CHF')]).toEqual(['12,50\u00a0€', '12,50\u00a0$', '12,50\u00a0CHF']);
		expect([formatCost(0), formatCost(0.001), formatCost(-3.47)]).toEqual(['0,00\u00a0€', '<\u00a00,01\u00a0€', '-3,47\u00a0€']);
		expect([1200, 12_000, 1_200_000].map((n) => formatCost(n))).toEqual(['1,2\u00a0k€', '12\u00a0k€', '1,2\u00a0M€']);
		expect([formatAmount(-12.5), formatPrice(0.006), formatPrice(0.15), formatPrice(2.5)]).toEqual(['-12,50\u00a0€', '0,0060\u00a0€', '0,150\u00a0€', '2,50\u00a0€']);
	});
});
