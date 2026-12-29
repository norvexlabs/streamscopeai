/**
 * What a send by hand says of itself: where the last one to a product stands,
 * and whether the answer to the click is in yet. A session is only queued by the
 * click, so the panel reads the products again until its delivery has settled.
 */
import { m } from '#lib/paraglide/messages.js';
import type { components } from '#lib/generated/api-types.js';
import { formatDateTime, formatTimeAgo } from '#lib/formatters.js';

export type ExportOffer = components['schemas']['ExportOffer'];

/** How often a queued send is looked at again, and for how long: the gateway
 *  sends one within a minute. */
export const LOOK_AGAIN_MS = 3_000;
export const LOOK_FOR_MS = 90_000;

/** A click on Send: when, and the time of the send before it. */
export interface Click {
	at: number;
	sentBefore: string | null;
}

export interface SendStatus {
	tone: 'plain' | 'busy' | 'good' | 'bad';
	text: string;
	/** Nothing more is expected soon: the deliveries list tells the rest. */
	follow?: boolean;
}

/** Whether the send of `click` has been answered: the product took it, or it
 *  was given up. */
export function settled(offer: ExportOffer, click: Click): boolean {
	return tookIt(offer, click) || offer.state === 'failed';
}

/** Whether to read the products again, `now`. */
export function lookAgain(offers: readonly ExportOffer[], clicks: ReadonlyMap<string, Click>, now: number): boolean {
	return offers.some((o) => {
		const click = clicks.get(o.destination_id);
		return click !== undefined && !settled(o, click) && now - click.at < LOOK_FOR_MS;
	});
}

/** A send later than the one before the click answers it, whatever waits now: a
 *  rule can ask for the session again at once. */
function tookIt(offer: ExportOffer, click: Click): boolean {
	return !!offer.sent_at && offer.sent_at !== click.sentBefore;
}

/** Where the last send of a session to this product stands, in words; `null`
 *  for one never sent there. */
export function sendStatus(offer: ExportOffer, click: Click | undefined, now: number): SendStatus | null {
	const why = offer.last_error;
	if (click && tookIt(offer, click)) return { tone: 'good', text: m.export_status_sent({ when: formatTimeAgo(offer.sent_at) }) };
	switch (offer.state) {
		case 'failed':
			return { tone: 'bad', text: why ? m.export_status_not_sent_why({ reason: why }) : m.export_status_not_sent(), follow: true };
		case 'waiting':
			if (why) return { tone: 'bad', text: notYet(why, offer.due_at), follow: true };
			if (click && now - click.at >= LOOK_FOR_MS) {
				return { tone: 'busy', text: m.export_status_still_waiting(), follow: true };
			}
			if (click) return { tone: 'busy', text: m.export_status_queued() };
			return { tone: 'plain', text: offer.sent_at ? m.export_status_sent_more({ when: formatTimeAgo(offer.sent_at) }) : m.export_status_waiting() };
		case 'sent':
			return { tone: 'plain', text: m.export_status_sent({ when: formatTimeAgo(offer.sent_at) }) };
		default:
			return null;
	}
}

function notYet(reason: string, next: string | null | undefined): string {
	return next ? m.export_status_not_yet_next({ reason, when: formatDateTime(next) }) : m.export_status_not_yet({ reason });
}
