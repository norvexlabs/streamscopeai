/** What the console says of an access request. */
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

const SHOWN = 3;

/** What is asked for, on one line. */
export function askedFor(content: Content): string {
	if (content.kind === 'skill') return `Skill ${content.name}`;
	if (content.kind === 'local_server') return `Local MCP server ${content.name}`;
	if (content.kind === 'other') return 'Something a newer version of the gateway knows';
	const { entries } = content;
	const more = entries.length - SHOWN;
	return entries.slice(0, SHOWN).join(', ') + (more > 0 ? ` and ${more} more` : '');
}
