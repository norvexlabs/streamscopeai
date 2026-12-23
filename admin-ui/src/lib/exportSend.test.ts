import { describe, expect, it } from 'vitest';
import { LOOK_FOR_MS, lookAgain, sendStatus, settled, type Click, type ExportOffer } from './exportSend.js';

const T0 = Date.parse('2026-12-22T10:00:00Z');
const at = (ms: number) => new Date(T0 + ms).toISOString();
const offer = (over: Partial<ExportOffer> = {}): ExportOffer => ({
	destination_id: 'd1',
	name: 'Phoenix',
	content_level: 'redacted',
	state: null,
	sent_at: null,
	due_at: null,
	last_error: null,
	...over,
});
const click: Click = { at: T0, sentBefore: null };
const follows = (o: ExportOffer, c: Click | null, after: number) => lookAgain([o], new Map(c ? [['d1', c]] : []), T0 + after);

describe('a send by hand', () => {
	it('is followed from queued to sent', () => {
		const queued = offer({ state: 'waiting' });
		expect(sendStatus(queued, click, T0)).toMatchObject({ tone: 'busy', text: 'Queued. It is sent within a minute' });
		expect(follows(queued, click, 0)).toBe(true);
		const sent = offer({ state: 'sent', sent_at: at(9_000) });
		expect(sendStatus(sent, click, T0 + 9_000)?.tone).toBe('good');
		expect(settled(sent, click)).toBe(true);
		expect(follows(sent, click, 9_000)).toBe(false);
	});

	it('is not answered by the send before it', () => {
		const again: Click = { at: T0, sentBefore: at(-60_000) };
		const queued = offer({ state: 'waiting', sent_at: at(-60_000) });
		expect(settled(queued, again)).toBe(false);
		expect(sendStatus(queued, again, T0)?.tone).toBe('busy');
		expect(settled({ ...queued, sent_at: at(1) }, again)).toBe(true);
	});

	it('is sent even when a rule asks for the session again at once', () => {
		expect(settled(offer({ state: 'waiting', sent_at: at(5_000) }), click)).toBe(true);
	});

	it('says why it was not sent, and whether it is tried again', () => {
		const down = offer({ state: 'waiting', last_error: 'the product did not answer in time', due_at: at(60_000) });
		const status = sendStatus(down, click, T0);
		expect(status).toMatchObject({ tone: 'bad', follow: true });
		expect(status?.text).toMatch(/^Not sent yet: the product did not answer in time\. Next try: /);
		expect(follows(down, click, 0)).toBe(true);
		const failed = offer({ state: 'failed', last_error: 'the product is turned off' });
		expect(sendStatus(failed, click, T0)).toMatchObject({ tone: 'bad', text: 'Not sent: the product is turned off', follow: true });
		expect(follows(failed, click, 0)).toBe(false);
	});

	it('is followed for a bounded time', () => {
		const queued = offer({ state: 'waiting' });
		expect(follows(queued, click, LOOK_FOR_MS - 1)).toBe(true);
		expect(follows(queued, click, LOOK_FOR_MS)).toBe(false);
		expect(sendStatus(queued, click, T0 + LOOK_FOR_MS - 1)?.follow).toBeUndefined();
		expect(sendStatus(queued, click, T0 + LOOK_FOR_MS)).toMatchObject({ tone: 'busy', follow: true });
	});

	it('is not followed where nobody clicked', () => {
		expect(follows(offer({ state: 'waiting' }), null, 0)).toBe(false);
		expect(sendStatus(offer(), undefined, T0)).toBeNull();
		expect(sendStatus(offer({ state: 'sent', sent_at: at(0) }), undefined, T0)?.tone).toBe('plain');
	});
});
