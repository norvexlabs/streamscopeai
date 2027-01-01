/** What the organisation made and named, for Ctrl+K: each with the page that opens it. */
import { adminApi } from '#lib/api-client.js';
import { fetchAllPages } from '#lib/api-helpers.js';
import { expertName } from '#lib/expertQuestions.js';
import { m } from '#lib/paraglide/messages.js';
import { PROFILE_KINDS } from '#lib/profileKinds.js';
import { profileLists, type ProfileListKind } from '#lib/scope.svelte.js';
import type { Destination } from '#lib/settingsIndex.js';

/** `spot` for what has no page of its own: its row in the list. */
const thing = (menu: string, kind: string, id: string, label: string, href: string, spot?: string): Destination => ({ id: `${href}#${id}`, label, within: kind, href, menu, spot });

type Read = { menu: string; read: () => Promise<Destination[]> };

const page = (offset: number, limit: number) => ({ params: { query: { offset, limit } } });

const READS: readonly Read[] = [
	{
		menu: '/workspaces',
		read: async () => (await fetchAllPages((o, l) => adminApi.GET('/api/v1/admin/workspaces', page(o, l)))).map((w) => thing('/workspaces', m.common_workspace(), w.id, w.name, `/workspaces/${w.id}`)),
	},
	{
		menu: '/gateways/llm',
		read: async () => (await fetchAllPages((o, l) => adminApi.GET('/api/v1/admin/servers', page(o, l)))).map((s) => thing('/gateways/llm', m.nav_palette_llm_server(), s.id, s.name, `/gateways/llm/servers/${s.id}`)),
	},
	{
		menu: '/gateways/mcp',
		read: async () => (await fetchAllPages((o, l) => adminApi.GET('/api/v1/admin/mcp/upstream-servers', page(o, l)))).map((s) => thing('/gateways/mcp', m.nav_palette_mcp_server(), s.id, s.name, '/gateways/mcp?tab=upstream-servers', s.name)),
	},
	{
		menu: '/transforms',
		read: async () => (await fetchAllPages((o, l) => adminApi.GET('/api/v1/admin/transforms/programs', page(o, l)))).map((p) => thing('/transforms', m.transform_page_title(), p.id, p.name, `/transforms/${p.id}`)),
	},
	{
		menu: '/experts',
		read: async () => (await fetchAllPages((o, l) => adminApi.GET('/api/v1/admin/experts', page(o, l)))).map((e) => thing('/experts', m.expert_column_expert(), e.id, expertName(e), '/experts?tab=experts', expertName(e))),
	},
	{
		menu: '/admin/tenants',
		read: async () => (await fetchAllPages((o, l) => adminApi.GET('/api/v1/admin/tenants', page(o, l)))).map((t) => thing('/admin/tenants', m.nav_palette_organisation(), t.id, t.name, `/admin/tenants/${t.slug}`)),
	},
	{
		menu: '/admin/overview',
		read: async () => {
			const { data } = await adminApi.GET('/api/v1/admin/global/runtime-config');
			return (data?.catalog ?? []).map((s) => thing('/admin/overview', `${m.common_settings()} › ${m.common_system()}`, s.token, s.token, '/settings?tab=system', s.token));
		},
	},
];

/** All of them on the pages of `menu`. One that cannot be read is left out: the
 *  pages and the settings are still found. */
export async function readThings(menu: ReadonlySet<string>): Promise<Destination[]> {
	const reads = READS.filter((r) => menu.has(r.menu)).map((r) => r.read());
	return (await Promise.allSettled(reads)).flatMap((r) => (r.status === 'fulfilled' ? r.value : []));
}

const PROFILES: readonly [ProfileListKind, () => readonly { id: string; name: string }[]][] = [
	['tools', () => profileLists.tools],
	['guardrail', () => profileLists.guardrail],
	['transform', () => profileLists.transform],
	['expert', () => profileLists.expert],
	['client_access', () => profileLists.clientAccess],
	['skills_mcp', () => profileLists.skillsMcp],
	['export', () => profileLists.sessionExport],
];

/** The profiles, as `profileLists` holds them. */
export function profileThings(menu: ReadonlySet<string>): Destination[] {
	return PROFILES.filter(([kind]) => menu.has(PROFILE_KINDS[kind].root)).flatMap(([kind, list]) => {
		const { root, noun } = PROFILE_KINDS[kind];
		return list().map((p) => thing(root, noun, p.id, p.name, `${root}/profiles/${p.id}`));
	});
}
