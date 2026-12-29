/** What the console says of an access request. */
import { formatNumber } from '#lib/formatters.js';
import { isBudget } from '#lib/portalAccess.js';
import type { components } from '#lib/generated/api-types.js';
import type { IconName, Tone } from '#lib/icons.js';
import { m } from '#lib/paraglide/messages.js';

type Content = components['schemas']['AccessRequestContent'];
type Status = components['schemas']['AccessRequestStatus'];
type Reach = components['schemas']['Reach'];

/** The skill of a request, as the review dialog reads one: its one version is
 *  the files that were sent, whose origin nobody checked. */
export function requestedSkill(
	content: Extract<components['schemas']['AccessRequestContent'], { kind: 'skill' }>,
	version: string,
	sent: string,
): components['schemas']['LibrarySkill'] {
	const { name, description, hash, file_count, has_scripts } = content;
	return {
		id: version,
		name,
		description,
		publisher: '',
		licence: '',
		source: '',
		warning: '',
		seeded: false,
		versions: [{ id: version, hash, fetched: true, file_count, has_scripts, created_at: sent, source_url: null, source_commit: null }],
		approved_in: [],
	};
}

export const REQUEST_STATUS: Record<Status, { label: string; icon: IconName; tone: Tone }> = {
	open: { get label() { return m.portal_access_status_open(); }, icon: 'clock', tone: 'warning' },
	approved: { get label() { return m.portal_access_status_approved(); }, icon: 'checkCircle', tone: 'success' },
	declined: { get label() { return m.portal_access_status_declined(); }, icon: 'blocked', tone: 'error' },
	withdrawn: { get label() { return m.portal_access_status_withdrawn(); }, icon: 'close', tone: 'neutral' },
};

/** How much a destination opens. */
export const REACH_LABELS: Record<Reach, () => string> = {
	host: m.access_req_reach_host,
	subdomains: m.access_req_reach_subdomains,
	address: m.access_req_reach_address,
	private: m.access_req_reach_private,
	internet: m.access_req_reach_internet,
	metadata: m.access_req_reach_metadata,
};

/** The limits of a member, as the console names them. */
const LIMIT_LABELS: Record<components['schemas']['LimitMetric'], () => string> = {
	requests_per_minute: m.access_req_limit_rpm,
	requests_per_minute_mcp: m.access_req_limit_rpm_mcp,
	requests_per_minute_a2a: m.access_req_limit_rpm_a2a,
	tokens_per_minute: m.access_req_limit_tpm,
	daily_budget: m.access_req_limit_daily,
	monthly_budget: m.access_req_limit_monthly,
};

type Offered = components['schemas']['Offered'] & { models?: string[]; model_count?: number };

/** What a request by name can be answered with; null for one that asks for
 *  something else. */
export function offeredFor(review: components['schemas']['AccessRequestReview']): Offered[] | null {
	if (review.kind === 'model') return review.providers;
	if (review.kind === 'mcp_server') return review.servers;
	return review.kind === 'client' ? review.clients : null;
}

/** The one to propose: the only one that is what the developer named. */
export function proposed(offered: Offered[]): string {
	const asked = offered.filter((o) => o.asked);
	return asked.length === 1 ? asked[0].id : '';
}

/** What else a provider brings than the model `asked` for. */
export function alsoOpens(provider: Offered, asked: string): string {
	const named = provider.models ?? [];
	const others = named.filter((m) => m.toLowerCase() !== asked.toLowerCase()).slice(0, SHOWN);
	const has = named.length > others.length && named.some((m) => m.toLowerCase() === asked.toLowerCase());
	const more = (provider.model_count ?? 0) - others.length - (has ? 1 : 0);
	if (others.length === 0) return '';
	return andMore(others.join(', '), more);
}

const SHOWN = 3;

const andMore = (names: string, more: number): string => (more > 0 ? m.access_req_and_more({ names, count: more }) : names);

/** What is asked for, on one line; a budget in `currency`. */
export function askedFor(content: Content, currency: string): string {
	if (content.kind === 'skill') return m.portal_access_skill({ name: content.name });
	if (content.kind === 'local_server') return m.portal_access_server({ name: content.name });
	if (content.kind === 'model') return m.portal_access_model({ name: content.name });
	if (content.kind === 'mcp_server') return m.portal_access_mcp_server({ name: content.name });
	if (content.kind === 'client') return m.portal_access_client({ name: content.name });
	if (content.kind === 'network_profile') return m.portal_access_network_profile({ name: content.name });
	if (content.kind === 'limit') {
		const amount = formatNumber(content.amount);
		return m.portal_access_limit({ limit: LIMIT_LABELS[content.metric](), amount: isBudget(content.metric) ? `${amount} ${currency}` : amount });
	}
	if (content.kind === 'automation_key') {
		const { name, days } = content;
		return days === 1 ? m.access_req_automation_key_one({ name }) : m.portal_access_automation_key({ name, days });
	}
	if (content.kind === 'other') return m.portal_access_other();
	const { entries } = content;
	const more = entries.length - SHOWN;
	return andMore(entries.slice(0, SHOWN).join(', '), more);
}
