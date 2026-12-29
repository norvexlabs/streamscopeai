/**
 * Typed sidebar navigation structure for the admin app.
 *
 * Three node kinds:
 *   - cluster: section header + items (Observability / Governance / Configuration).
 *   - subtree: parent leaf with an expandable child list (Dashboard, Gateways).
 *   - leaf:    a single navigable route.
 *
 * Visibility flags propagate from a subtree to its children when applied to
 * the parent — kept on individual leaves only when they need to differ.
 *
 * The renderer applies two propagation rules:
 *   - a subtree parent auto-hides when ALL its children hide
 *   - a cluster header auto-hides when ALL its items hide
 */

import type { IconName } from './icons';
import { m } from './paraglide/messages.js';
import type { PortalPage } from './portalPages.svelte.js';

export type NavLeaf = {
	kind: 'leaf';
	href: string;
	label: string;
	icon: IconName;
	hideForSystem?: boolean;
	superAdminOnly?: boolean;
	/** Only render on the Kairos VM appliance (the host daemon is configured). */
	applianceOnly?: boolean;
	/** Portal: only render for a manager (of any of their workspaces). */
	managerOnly?: boolean;
	/** Portal: the page an administrator can hide for the viewer's workspaces
	 *  (a Portal & clients profile) — left out while it is hidden. */
	portalPage?: PortalPage;
	/** Portal: only for a viewer who can make an API key in some workspace, or
	 *  still has one. */
	personalKeys?: boolean;
};

export type NavSubtree = {
	kind: 'subtree';
	href: string; // parent route — clicked goes to an index page
	label: string;
	icon: IconName;
	children: NavLeaf[];
	hideForSystem?: boolean;
	superAdminOnly?: boolean;
	applianceOnly?: boolean;
};

export type NavCluster = {
	kind: 'cluster';
	label: string;
	items: (NavLeaf | NavSubtree)[];
};

// Portal sidebar — same `<SidebarNav>` component as admin. Home is the landing
// page and stands alone at the top; then what a member did, what they may do
// and ask for, what they set up once, and the team page a manager runs.
// Every leaf is bookmarkable; no tabs anywhere in the portal.
//
// Built lazily (not a module-level const) because the labels are localized via
// `m.*()`: those must resolve in the active request/render locale, so call this
// inside a component `$derived`, never at module load.
export function buildPortalNav(): NavCluster[] {
	return [
		{
			kind: 'cluster',
			label: '',
			items: [{ kind: 'leaf', href: '/portal/home', label: m.nav_portal_home(), icon: 'home' }],
		},
		{
			kind: 'cluster',
			label: m.nav_portal_cluster_activity(),
			items: [
				{ kind: 'leaf', href: '/portal/sessions', label: m.nav_portal_sessions(), icon: 'chat', portalPage: 'sessions' },
				{ kind: 'leaf', href: '/portal/audit', label: m.nav_portal_requests(), icon: 'requests', portalPage: 'requests' },
			],
		},
		{
			kind: 'cluster',
			label: m.nav_portal_cluster_set_up(),
			items: [
				{ kind: 'leaf', href: '/portal/access', label: m.nav_portal_my_access(), icon: 'clipboardCheck' },
				{ kind: 'leaf', href: '/portal/quickstart', label: m.nav_portal_quickstart(), icon: 'compass' },
				{ kind: 'leaf', href: '/portal/mcp/connections', label: m.nav_portal_sign_ins(), icon: 'lock' },
				{ kind: 'leaf', href: '/portal/mcp/test', label: m.nav_portal_try_server(), icon: 'wrench' },
				{ kind: 'leaf', href: '/portal/keys', label: m.nav_portal_api_keys(), icon: 'key', personalKeys: true },
			],
		},
		{
			kind: 'cluster',
			label: m.nav_portal_cluster_team(),
			items: [
				{ kind: 'leaf', href: '/portal/team', label: m.nav_portal_members_limits(), icon: 'users', managerOnly: true },
			],
		},
	];
}

/** The gateways, in sidebar order — the one list both the Gateways subtree and
 *  the `/gateways` landing page render. A gateway added here must also get a
 *  landing tile: the page keys its tile content by `GatewayHref`, so a missing
 *  entry fails svelte-check instead of shipping a hub that omits it. */
export const gatewayNav = [
	{ kind: 'leaf', href: '/gateways/llm', label: 'LLM', icon: 'bars3' },
	{ kind: 'leaf', href: '/gateways/mcp', label: 'MCP', icon: 'bolt' },
	{ kind: 'leaf', href: '/gateways/a2a', label: 'A2A', icon: 'users' },
] as const satisfies readonly NavLeaf[];

export type GatewayHref = (typeof gatewayNav)[number]['href'];

// Each label is a getter: the tree is shared by every request of the server, so
// its text is read when it is shown, in the language of that request.
export const adminNav: NavCluster[] = [
	{
		// Platform-operator surface. Every item is superAdminOnly, so the whole
		// cluster auto-hides for regular tenants — it is visible only inside the
		// SYSTEM tenant.
		kind: 'cluster',
		get label() { return m.nav_admin_platform(); },
		items: [
			{ kind: 'leaf', href: '/admin/overview', get label() { return m.common_overview(); }, icon: 'home', superAdminOnly: true },
			{ kind: 'leaf', href: '/admin/tenants', get label() { return m.nav_admin_tenants(); }, icon: 'building', superAdminOnly: true },
			{ kind: 'leaf', href: '/admin/edge', get label() { return m.nav_admin_edge_nodes(); }, icon: 'edge', superAdminOnly: true },
			{ kind: 'leaf', href: '/admin/appliance', get label() { return m.nav_admin_appliance(); }, icon: 'cube', superAdminOnly: true, applianceOnly: true },
		],
	},
	{
		kind: 'cluster',
		get label() { return m.nav_admin_observability(); },
		items: [
			{
				kind: 'subtree',
				href: '/dashboard',
				get label() { return m.nav_admin_dashboard(); },
				icon: 'home',
				hideForSystem: true,
				children: [
					{ kind: 'leaf', href: '/dashboard', get label() { return m.common_overview(); }, icon: 'home' },
					{ kind: 'leaf', href: '/dashboard/llm', label: 'LLM', icon: 'bars3' },
					{ kind: 'leaf', href: '/dashboard/servers', get label() { return m.common_servers(); }, icon: 'edge' },
					{ kind: 'leaf', href: '/dashboard/media', get label() { return m.nav_admin_media(); }, icon: 'image' },
					{ kind: 'leaf', href: '/dashboard/mcp', label: 'MCP', icon: 'bolt' },
					{ kind: 'leaf', href: '/dashboard/web', get label() { return m.common_web(); }, icon: 'globe' },
					{ kind: 'leaf', href: '/dashboard/a2a', label: 'A2A', icon: 'users' },
					{ kind: 'leaf', href: '/dashboard/users', get label() { return m.common_users(); }, icon: 'users' },
					{ kind: 'leaf', href: '/dashboard/tools', get label() { return m.common_tools(); }, icon: 'settings' },
					{ kind: 'leaf', href: '/dashboard/transforms', get label() { return m.common_transforms(); }, icon: 'bolt' },
					{ kind: 'leaf', href: '/dashboard/guardrail', get label() { return m.common_guardrail(); }, icon: 'shield' },
					{ kind: 'leaf', href: '/dashboard/experts', get label() { return m.common_experts(); }, icon: 'lightbulb' },
					{ kind: 'leaf', href: '/dashboard/proxy', get label() { return m.nav_admin_proxy(); }, icon: 'arrowRight' },
				],
			},
			{ kind: 'leaf', href: '/sessions', get label() { return m.common_sessions(); }, icon: 'chat', hideForSystem: true },
			{ kind: 'leaf', href: '/tool-calls', get label() { return m.nav_admin_tool_calls(); }, icon: 'bag', hideForSystem: true },
			{ kind: 'leaf', href: '/audit', get label() { return m.nav_admin_audit_log(); }, icon: 'audit', hideForSystem: true },
		],
	},
	{
		kind: 'cluster',
		get label() { return m.nav_admin_governance(); },
		items: [
			{ kind: 'leaf', href: '/workspaces', get label() { return m.common_workspaces(); }, icon: 'building', hideForSystem: true },
			// Keys stays visible in SYSTEM scope: that's where Operator (super-admin)
			// automation keys are minted/revoked for system service accounts.
			{ kind: 'leaf', href: '/users', get label() { return m.common_keys(); }, icon: 'users' },
			{ kind: 'leaf', href: '/policy', get label() { return m.nav_admin_tool_policy(); }, icon: 'policy', hideForSystem: true },
			{ kind: 'leaf', href: '/guardrail', get label() { return m.common_guardrail(); }, icon: 'shield', hideForSystem: true },
			{ kind: 'leaf', href: '/transforms', get label() { return m.common_transforms(); }, icon: 'bolt', hideForSystem: true },
			{ kind: 'leaf', href: '/experts', get label() { return m.common_experts(); }, icon: 'lightbulb', hideForSystem: true },
			{ kind: 'leaf', href: '/client-access', get label() { return m.nav_admin_portal_clients(); }, icon: 'clipboardCheck', hideForSystem: true },
			{ kind: 'leaf', href: '/skills', get label() { return m.nav_admin_skills_mcp(); }, icon: 'book', hideForSystem: true },
			{ kind: 'leaf', href: '/access-requests', get label() { return m.nav_admin_access_requests(); }, icon: 'bell', hideForSystem: true },
			{ kind: 'leaf', href: '/destinations', get label() { return m.nav_admin_destinations(); }, icon: 'compass', hideForSystem: true },
			{ kind: 'leaf', href: '/export', get label() { return m.nav_admin_session_export(); }, icon: 'externalLink', hideForSystem: true },
		],
	},
	{
		kind: 'cluster',
		get label() { return m.nav_admin_configuration(); },
		items: [
			{ kind: 'leaf', href: '/clients', get label() { return m.nav_admin_clients(); }, icon: 'desktop', hideForSystem: true },
			{
				kind: 'subtree',
				href: '/gateways',
				get label() { return m.nav_admin_gateways(); },
				icon: 'cube',
				hideForSystem: true,
				children: [...gatewayNav],
			},
			{ kind: 'leaf', href: '/auth', get label() { return m.nav_admin_auth(); }, icon: 'lock' },
			{ kind: 'leaf', href: '/admin-audit', get label() { return m.nav_admin_admin_audit(); }, icon: 'audit' },
			{ kind: 'leaf', href: '/settings', get label() { return m.common_settings(); }, icon: 'cog' },
		],
	},
];

/** Filter the nav tree against the current viewer's flags. Empty subtrees and
 *  empty clusters auto-hide. Returns a new array — never mutates input. */
export function filterNavForViewer(
	nav: NavCluster[],
	ctx: {
		isSystemTenant: boolean;
		isSuperAdmin: boolean;
		isAppliance?: boolean;
		isManager?: boolean;
		/** Portal: the pages hidden for the viewer's workspaces. */
		hiddenPages?: readonly PortalPage[];
		/** Portal: no workspace of the viewer has personal API keys. */
		noPersonalKeys?: boolean;
		/** Portal: the viewer still has a key that works and that the portal lists. */
		hasLiveKeys?: boolean;
	},
): NavCluster[] {
	const visible = (item: NavLeaf | NavSubtree): boolean => {
		if ('managerOnly' in item && item.managerOnly && !ctx.isManager) return false;
		if ('portalPage' in item && item.portalPage && ctx.hiddenPages?.includes(item.portalPage)) return false;
		if ('personalKeys' in item && item.personalKeys && ctx.noPersonalKeys && !ctx.hasLiveKeys) return false;
		if (item.superAdminOnly && !ctx.isSuperAdmin) return false;
		if (item.hideForSystem && ctx.isSystemTenant) return false;
		if (item.applianceOnly && !ctx.isAppliance) return false;
		return true;
	};

	const out: NavCluster[] = [];
	for (const cluster of nav) {
		const items: (NavLeaf | NavSubtree)[] = [];
		for (const item of cluster.items) {
			if (!visible(item)) continue;
			if (item.kind === 'subtree') {
				const children = item.children.filter((c) => visible(c) && visible(item));
				if (children.length === 0) continue;
				items.push({ ...item, children });
			} else {
				items.push(item);
			}
		}
		if (items.length > 0) out.push({ ...cluster, items });
	}
	return out;
}

/** Return a copy of the nav tree with every href mapped through `scope` — used to
 *  prefix tenant-relative hrefs with the per-tenant URL scope (/t/<slug>,
 *  /portal/t/<slug>) before rendering. The sidebar then matches against the full
 *  pathname and navigates to the scoped href with no scope-awareness of its own. */
export function scopeNav(nav: NavCluster[], scope: (href: string) => string): NavCluster[] {
	return nav.map((cluster) => ({
		...cluster,
		items: cluster.items.map((item) =>
			item.kind === 'subtree'
				? {
						...item,
						href: scope(item.href),
						children: item.children.map((c) => ({ ...c, href: scope(c.href) })),
					}
				: { ...item, href: scope(item.href) },
		),
	}));
}

/** The menu entry a pathname belongs to: its own, else the deepest one above it
 *  (the page of one session or one request is under its list). */
export function activeLeafHref(nav: NavCluster[], pathname: string): string | null {
	const leaves = nav.flatMap((c) => c.items.flatMap((i) => (i.kind === 'subtree' ? i.children : [i])));
	const above = leaves.map((l) => l.href).filter((h) => pathname === h || pathname.startsWith(h + '/'));
	return above.reduce<string | null>((best, h) => (best === null || h.length > best.length ? h : best), null);
}

/** Find which subtree (if any) contains the given pathname. Returns the subtree
 *  href so the renderer can auto-expand the right group. Exact match wins;
 *  prefix matches handle nested routes (`/dashboard/llm` → `/dashboard`). */
export function activeSubtreeHref(nav: NavCluster[], pathname: string): string | null {
	for (const cluster of nav) {
		for (const item of cluster.items) {
			if (item.kind !== 'subtree') continue;
			if (item.children.some((c) => c.href === pathname)) return item.href;
			if (pathname.startsWith(item.href + '/')) return item.href;
		}
	}
	return null;
}

/** One breadcrumb: a label and the tenant-RELATIVE href it links to (`''` for
 *  a cluster heading, which is not a route). */
export type Crumb = { label: string; href: string };

/** A path segment naming one row rather than a page, when the route is not
 *  known: a UUID or a number. */
const ID_SEGMENT = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d+)$/i;

/** The label for the path below the deepest nav entry: its last segment that
 *  names a page (`/profiles/<uuid>` → "Profiles"), or "Details" when every
 *  segment names a row. A row's id or slug never becomes a label. */
function tailLabel(tail: string[], isRow: (segment: string, index: number) => boolean): string {
	const named = tail.filter((s, i) => !isRow(s, i));
	const last = named[named.length - 1];
	if (!last) return m.nav_admin_details();
	if (last === 'profiles') return m.common_profiles();
	if (last === 'servers') return m.common_servers();
	if (last === 'activity') return m.nav_portal_cluster_activity();
	const words = last.replace(/[-_]+/g, ' ');
	return words.charAt(0).toUpperCase() + words.slice(1);
}

/** The header breadcrumb for a tenant-RELATIVE pathname: the deepest nav entry
 *  the path is at or under, with its cluster (and subtree parent), then — for a
 *  path below that entry — one last crumb for the page itself. Every crumb's
 *  href is distinct, so the list can be keyed by it.
 *
 *  `routeId` is the matched route, tenant-relative (`/admin/tenants/[detail]`):
 *  a segment its `[param]` names is a row, whatever it looks like (a slug
 *  included). Without it, a UUID or a number is taken for a row. */
export function breadcrumbFor(nav: NavCluster[], pathname: string, routeId?: string | null): Crumb[] {
	if (pathname === '/') return [{ get label() { return m.nav_admin_dashboard(); }, href: '/dashboard' }];
	// A `(group)` segment never reaches the URL; a rest or optional parameter
	// spans a variable number of segments, so such a route cannot be aligned
	// segment by segment and the id check stands in for it.
	const routeSegments =
		routeId && !/\[\[|\[\.\.\./.test(routeId)
			? routeId.split('/').filter((seg) => seg && !/^\(.+\)$/.test(seg))
			: null;
	const pathSegments = pathname.split('/').filter(Boolean);
	const isRowAt = (segment: string, index: number) =>
		routeSegments ? /^\[.+\]$/.test(routeSegments[index] ?? '') : ID_SEGMENT.test(segment);
	let best: { href: string; crumbs: Crumb[] } | null = null;
	const consider = (href: string, crumbs: Crumb[]) => {
		if (href !== pathname && !pathname.startsWith(href + '/')) return;
		if (!best || href.length > best.href.length) best = { href, crumbs };
	};
	for (const cluster of nav) {
		const heading: Crumb = { label: cluster.label, href: '' };
		for (const item of cluster.items) {
			const own: Crumb = { label: item.label, href: item.href };
			consider(item.href, [heading, own]);
			if (item.kind !== 'subtree') continue;
			for (const child of item.children) {
				// A subtree's index leaf shares the parent's href: the parent
				// crumb already names it.
				if (child.href === item.href) continue;
				consider(child.href, [heading, own, { label: child.label, href: child.href }]);
			}
		}
	}
	const found = best as { href: string; crumbs: Crumb[] } | null;
	const depth = found ? found.href.split('/').filter(Boolean).length : 0;
	const tail = pathSegments.slice(depth);
	const label = tailLabel(tail, (seg, i) => isRowAt(seg, depth + i));
	if (!found) return [{ label, href: pathname }];
	if (tail.length === 0) return found.crumbs;
	return [...found.crumbs, { label, href: pathname }];
}
