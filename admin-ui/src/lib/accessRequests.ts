/** What the console says of an access request. */
import { isBudget } from '#lib/portalAccess.js';
import type { components } from '#lib/generated/api-types.js';
import type { IconName, Tone } from '#lib/icons.js';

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
	open: { label: 'Pending', icon: 'clock', tone: 'warning' },
	approved: { label: 'Approved', icon: 'checkCircle', tone: 'success' },
	declined: { label: 'Declined', icon: 'blocked', tone: 'error' },
	withdrawn: { label: 'Withdrawn', icon: 'close', tone: 'neutral' },
};

/** How much a destination opens. */
export const REACH_LABELS: Record<Reach, string> = {
	host: 'one host',
	subdomains: 'every name under it',
	address: 'one address',
	private: 'a private network',
	internet: 'the whole Internet',
	metadata: 'the cloud metadata address',
};

/** The limits of a member, as the console names them. */
const LIMIT_LABELS: Record<components['schemas']['LimitMetric'], string> = {
	requests_per_minute: 'LLM requests per minute',
	requests_per_minute_mcp: 'MCP requests per minute',
	requests_per_minute_a2a: 'A2A requests per minute',
	tokens_per_minute: 'Tokens per minute',
	daily_budget: 'Daily budget',
	monthly_budget: 'Monthly budget',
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
	return others.join(', ') + (more > 0 ? ` and ${more} more` : '');
}

const SHOWN = 3;

/** What is asked for, on one line; a budget in `currency`. */
export function askedFor(content: Content, currency: string): string {
	if (content.kind === 'skill') return `Skill ${content.name}`;
	if (content.kind === 'local_server') return `Local MCP server ${content.name}`;
	if (content.kind === 'model') return `Model ${content.name}`;
	if (content.kind === 'mcp_server') return `Remote MCP server ${content.name}`;
	if (content.kind === 'client') return `AI client ${content.name}`;
	if (content.kind === 'network_profile') return `Network profile ${content.name}`;
	if (content.kind === 'limit') return `${LIMIT_LABELS[content.metric]}: ${content.amount.toLocaleString('en')}${isBudget(content.metric) ? ` ${currency}` : ''}`;
	if (content.kind === 'automation_key') return `Automation key for ${content.name}, ${content.days} day${content.days === 1 ? '' : 's'}`;
	if (content.kind === 'other') return 'Something a newer version of the gateway knows';
	const { entries } = content;
	const more = entries.length - SHOWN;
	return entries.slice(0, SHOWN).join(', ') + (more > 0 ? ` and ${more} more` : '');
}
