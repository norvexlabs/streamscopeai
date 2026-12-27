<script lang="ts">
  import FormError from '#lib/components/forms/FormError.svelte';
	import { adminApi } from '#lib/api-client.js';
	import { thref } from '#lib/tenant.js';
	import { auditHref, requestHref } from '#lib/deeplinks.js';
	import { drillHref, drillLink } from '#lib/drillLinks.svelte.js';
	import type { PageProps } from './$types';

	let { params }: PageProps = $props();

	let slug = $derived(params.slug);
	import type { components } from '#lib/generated/api-types.js';
	import { consoleScope, currentPeriodQuery, currentWorkspaceQuery, dashboardWorkspaceParam } from '#lib/scope.svelte.js';
	import { usePeriodicLoad } from '#lib/hooks.svelte.js';
	import { LatestRead, readFailure } from '#lib/latestRead.js';
	import { formatCount, formatCost, formatShare, formatSpend, formatTokens } from '#lib/formatters.js';
	import { amountBeside } from '#lib/spend.js';
	import { periodChange, rateChange } from '#lib/periodChange.js';
	import { callRow } from '#lib/callList.js';
	import Callout from '#lib/components/Callout.svelte';
	import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
	import Panel from '#lib/components/dashboard/Panel.svelte';
	import AttentionCard from '#lib/components/dashboard/AttentionCard.svelte';
	import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
	import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
	import FailurePanel from '#lib/components/dashboard/FailurePanel.svelte';
	import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
	import TimeSeriesChart from '#lib/components/charts/TimeSeriesChart.svelte';
	import type { ChartRow, ChartSeries } from '#lib/chartSeries.js';
	import { trailingIncomplete } from '#lib/chartHelpers.js';
	import { FAILURE_CLASSES, failureColor, failureLabel, type FailureClass } from '#lib/failures.js';
	import { upstreamAttention } from '#lib/endpoints.js';
	import { KEY_EXPIRY_WINDOW_DAYS } from '#lib/constants.js';

	// A figure's link is its `drill_down`: the list, query and window it was
	// counted under. Workspace-only scope for the one link that is no figure:
	// the persistent notification feed, NOT filtered by the header period.
	// Carrying the period there could open a window that excludes the very rows
	// an item is about, stranding the link on an empty list.
	const linkWorkspace = $derived(dashboardWorkspaceParam(consoleScope.workspace));

	type CrossTimeseriesResponse = components['schemas']['CrossTimeseriesResponse'];
	type NotificationItem = components['schemas']['NotificationItem'];
	type BreakdownEntry = components['schemas']['BreakdownEntry'];
	type McpInvocationCount = components['schemas']['McpInvocationCount'];
	type McpUpstreamRow = components['schemas']['McpUpstreamServerRow'];
	type A2aBreakdownItem = components['schemas']['A2aBreakdownItem'];
	type UpstreamSparkline = components['schemas']['UpstreamSparkline'];
	type AttentionResponse = components['schemas']['AttentionResponse'];

	let attention = $state<AttentionResponse | null>(null);
	let attentionError = $state('');
	let timeseries = $state<CrossTimeseriesResponse | null>(null);
	let notifications = $state<NotificationItem[]>([]);
	let topLlmUpstreams = $state<BreakdownEntry[]>([]);
	let topMcpUpstreams = $state<McpInvocationCount[]>([]);
	let topA2aAgents = $state<A2aBreakdownItem[]>([]);
	let mcpUpstreamLookup = $state<Record<string, McpUpstreamRow>>({});
	let llmSparklines = $state<Record<string, number[]>>({});
	let mcpSparklines = $state<Record<string, number[]>>({});
	let a2aSparklines = $state<Record<string, number[]>>({});
	let llmBucketStarts = $state<string[]>([]);
	let mcpBucketStarts = $state<string[]>([]);
	let a2aBucketStarts = $state<string[]>([]);
	let llmBucketSecs = $state(86_400);
	let mcpBucketSecs = $state(86_400);
	let a2aBucketSecs = $state(86_400);
	let timeseriesError = $state('');
	let notificationsError = $state('');
	let llmError = $state('');
	let mcpError = $state('');
	let a2aError = $state('');
	let overview = $state<components['schemas']['CrossOverview'] | null>(null);
	let overviewError = $state('');
	let cache = $state<components['schemas']['CacheAnalyticsResponse'] | null>(null);
	let loading = $state(true);

	// Gated on cached traffic in the SELECTED window, not on a preset existing:
	// the figure is period- and workspace-scoped, so a chip shown for a
	// bound-but-idle preset could only ever read zero.
	const cacheActive = $derived((cache?.lookups ?? 0) > 0 || (cache?.bypassed ?? 0) > 0);
	// A negative net is real and actionable (a semantic alias buying embeddings
	// on prompts nobody repeats), so it reads as an error rather than a small win.
	// Neutral when the window straddles a currency change: no single net figure.
	const cacheNetColor = $derived(
		cache?.savings == null
			? 'var(--text-secondary)'
			: cache.savings.net_saved < 0
				? 'var(--error)'
				: 'var(--success)',
	);

	const reads = new LatestRead();
	async function loadAll() {
		loading = true;
		// Global workspace scope rides on every panel alongside the period. The
		// default scope excludes the Agent workspace, so the agent's own traffic
		// no longer inflates the attention counts.
		const params = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
		const settled = reads.begin(params);
		const [att, ts, er, llm, mcp, mcpServers, a2a, llmSpark, mcpSpark, a2aSpark, cacheRes, totalsRes] = await Promise.all([
			adminApi.GET('/api/v1/admin/analytics/cross/attention', {
				params: { query: { ...params, expiry_window_days: KEY_EXPIRY_WINDOW_DAYS } },
			}),
			adminApi.GET('/api/v1/admin/analytics/cross/timeseries', { params: { query: params } }),
			adminApi.GET('/api/v1/admin/notifications', {
				params: { query: { ...currentWorkspaceQuery(), limit: 8 } },
			}),
			adminApi.GET('/api/v1/admin/analytics/breakdown', {
				// The LLM page's default order.
				params: { query: { ...params, by: 'server', sort_by: 'cost' } },
			}),
			adminApi.GET('/api/v1/admin/mcp/dashboard/by-upstream', {
				params: { query: { ...params, limit: 4 } },
			}),
			adminApi.GET('/api/v1/admin/mcp/upstream-servers', {
				params: { query: { limit: 200 } },
			}),
			adminApi.GET('/api/v1/admin/a2a/dashboard/by-agent', {
				params: { query: { ...params, limit: 4 } },
			}),
			adminApi.GET('/api/v1/admin/analytics/cross/upstream-timeseries', {
				// Busiest first, where the list is costliest first: enough to cover it.
				params: { query: { ...params, kind: 'llm', limit: 12 } },
			}),
			adminApi.GET('/api/v1/admin/analytics/cross/upstream-timeseries', {
				params: { query: { ...params, kind: 'mcp', limit: 4 } },
			}),
			adminApi.GET('/api/v1/admin/analytics/cross/upstream-timeseries', {
				params: { query: { ...params, kind: 'a2a', limit: 4 } },
			}),
			adminApi.GET('/api/v1/admin/analytics/cache', { params: { query: params } }),
			adminApi.GET('/api/v1/admin/analytics/cross/overview', { params: { query: params } }),
		]);
		const read = settled();
		if (!read) return;
		overview = read.settle(totalsRes.data, overview, null);
		overviewError = readFailure([totalsRes, cacheRes], read.kept);
		attention = read.settle(att.data, attention, null);
		attentionError = readFailure([att], read.kept);
		timeseries = read.settle(ts.data, timeseries, null);
		timeseriesError = readFailure([ts], read.kept);
		notifications = read.settle(er.data?.items, notifications, []);
		notificationsError = readFailure([er], read.kept);

		topLlmUpstreams = read.settle(llm.data?.entries.slice(0, 4), topLlmUpstreams, []);
		topMcpUpstreams = read.settle(mcp.data?.items.slice(0, 4), topMcpUpstreams, []);
		topA2aAgents = read.settle(a2a.data?.items.slice(0, 4), topA2aAgents, []);
		llmError = readFailure([llm], read.kept);
		mcpError = readFailure([mcp], read.kept);
		a2aError = readFailure([a2a], read.kept);
		// Names only: without one, a row shows its id.
		if (mcpServers.data) mcpUpstreamLookup = Object.fromEntries(mcpServers.data.items.map((row) => [row.id, row]));
		const byKey = (rows: UpstreamSparkline[] | undefined) => rows && Object.fromEntries(rows.map((r) => [r.key, r.buckets]));
		llmSparklines = read.settle(byKey(llmSpark.data?.upstreams), llmSparklines, {});
		llmBucketStarts = read.settle(llmSpark.data?.bucket_starts, llmBucketStarts, []);
		llmBucketSecs = read.settle(llmSpark.data?.bucket_secs, llmBucketSecs, 86_400);
		mcpSparklines = read.settle(byKey(mcpSpark.data?.upstreams), mcpSparklines, {});
		mcpBucketStarts = read.settle(mcpSpark.data?.bucket_starts, mcpBucketStarts, []);
		mcpBucketSecs = read.settle(mcpSpark.data?.bucket_secs, mcpBucketSecs, 86_400);
		a2aSparklines = read.settle(byKey(a2aSpark.data?.upstreams), a2aSparklines, {});
		a2aBucketStarts = read.settle(a2aSpark.data?.bucket_starts, a2aBucketStarts, []);
		a2aBucketSecs = read.settle(a2aSpark.data?.bucket_secs, a2aBucketSecs, 86_400);
		cache = read.settle(cacheRes.data, cache, null);
		loading = false;
	}

	usePeriodicLoad(loadAll);

	// Attention queue tile derivations — one per category. The card severity
	// caps at the worst-case (expired creds → critical; expiring soon → warning;
	// else info). Subtitle wording stays terse so the four tiles read at a
	// glance.
	const alertsSeverity = $derived<'critical' | 'warning' | 'info' | 'ok'>(
		!attention || attention.alerts.total === 0
			? 'ok'
			: attention.alerts.major > 0
				? 'critical'
				: 'warning',
	);
	const alertsSubtitle = $derived(
		attention && attention.alerts.total > 0
			? `${attention.alerts.major} major · ${attention.alerts.minor} minor`
			: undefined,
	);

	const blockedSeverity = $derived<'critical' | 'warning' | 'info' | 'ok'>(
		!attention || attention.blocked.total === 0 ? 'ok' : 'warning',
	);
	const blockedSubtitle = $derived(
		attention && attention.blocked.top_rule_id
			? `top rule: ${attention.blocked.top_rule_id}`
			: undefined,
	);

	// Guardrail: a finding — or content the scan could not cover in full — is a
	// warning; a stripped (enforce) block is critical. Subtitle surfaces the
	// stripped count when non-zero.
	const guardrailSeverity = $derived<'critical' | 'warning' | 'info' | 'ok'>(
		!attention || attention.guardrail.total === 0
			? 'ok'
			: attention.guardrail.blocked > 0
				? 'critical'
				: 'warning',
	);
	const guardrailSubtitle = $derived(
		attention && attention.guardrail.blocked > 0
			? `${attention.guardrail.blocked} stripped`
			: undefined,
	);

	const expiringSeverity = $derived<'critical' | 'warning' | 'info' | 'ok'>(
		!attention || attention.expiring.total === 0
			? 'ok'
			: attention.expiring.expired > 0 || attention.expiring.lt_24h > 0
				? 'critical'
				: 'warning',
	);
	// The Keys page's "Expired or expiring keys" status lists what the tile counts: every
	// unrevoked key of the organisation past or within KEY_EXPIRY_WINDOW_DAYS
	// of its expiry, whatever the workspace selector says.
	const expiringHref = $derived(thref(slug, '/users?status=expiring'));
	const expiringSubtitle = $derived.by(() => {
		if (!attention || attention.expiring.total === 0) return undefined;
		const parts: string[] = [];
		if (attention.expiring.expired > 0) parts.push(`${attention.expiring.expired} expired`);
		if (attention.expiring.lt_24h > 0) parts.push(`${attention.expiring.lt_24h} <24h`);
		const rest = attention.expiring.lt_7d - attention.expiring.expired - attention.expiring.lt_24h;
		if (rest > 0) parts.push(`${rest} <${attention.expiry_window_days}d`);
		return parts.join(' · ');
	});

	// Keys that still work while the person who made them lost the role: the Keys
	// page's "Maker has left" status lists the same ones.
	const makerLeftHref = $derived(thref(slug, '/users?status=maker_left'));

	// The activity tiles count over the header period, labelled as every other
	// period-scoped card of the dashboards is.
	const attentionPeriod = $derived(`${consoleScope.periodDays}d`);

	// Upstream health — the servers' state NOW (and refusals in the window).
	// The rule lives in `upstreamAttention`, beside the server health it reads.
	const upstreams = $derived(attention ? upstreamAttention(attention.upstreams) : null);

	// Budget tile — scopes at/over (critical) or approaching (warning) their cap
	// this period. Count is the breach total; the worst offender drives the link.
	const budgetSeverity = $derived<'critical' | 'warning' | 'info' | 'ok'>(
		!attention
			? 'ok'
			: attention.budget.breached > 0
				? 'critical'
				: attention.budget.approaching > 0
					? 'warning'
					: 'ok',
	);
	const budgetSubtitle = $derived.by(() => {
		if (!attention) return undefined;
		const parts: string[] = [];
		if (attention.budget.breached > 0) parts.push(`${attention.budget.breached} over`);
		if (attention.budget.approaching > 0) parts.push(`${attention.budget.approaching} near`);
		if (attention.budget.worst_ratio != null && parts.length > 0)
			parts.push(`worst ${Math.round(attention.budget.worst_ratio * 100)}%`);
		return parts.length > 0 ? parts.join(' · ') : undefined;
	});
	// A member's limit lives on its workspace's Limits tab.
	const budgetHref = $derived(
		attention?.budget.worst_scope_kind === 'user' && attention.budget.worst_workspace_id
			? thref(slug, `/workspaces/${attention.budget.worst_workspace_id}?tab=limits`)
			: attention?.budget.worst_scope_kind === 'workspace' && attention.budget.worst_scope_id
				? thref(slug, `/workspaces/${attention.budget.worst_scope_id}`)
				: attention?.budget.worst_scope_kind === 'key'
					? thref(slug, '/users')
					: thref(slug, '/workspaces'),
	);

	// Alerts tile click-through: the sessions it counts, major and minor.
	const alertsHref = $derived(attention ? thref(slug, drillHref(attention.alerts.drill_down)) : undefined);

	// The headline figures of the period, each against the one before it.
	const before = $derived(overview?.previous);
	const period = $derived(`${consoleScope.periodDays}d`);
	const failed = $derived(
		Object.fromEntries(FAILURE_CLASSES.map((c) => [c, overview?.failures.find((f) => f.class === c)?.count ?? 0])) as Record<FailureClass, number>,
	);
	/** The requests whose work was not done, and not because the client left. */
	const lost = $derived(overview?.error_count ?? 0);
	const headline = $derived([
		{
			label: 'Spend',
			value: overview ? formatSpend(overview.spend) : '--',
			subtitle: overview ? `${formatTokens(overview.total_tokens)} tokens` : undefined,
			icon: 'cost' as const,
			trendValue: overview?.spend?.amount,
			change:
				overview?.spend && before?.spend?.currency === overview.spend.currency
					? periodChange(overview.spend.amount, before.spend.amount)
					: null,
			href: '/dashboard/llm',
		},
		{
			label: 'Requests',
			value: overview ? formatCount(overview.total_requests) : '--',
			subtitle: overview ? `${formatCount(overview.total_sessions)} sessions` : undefined,
			icon: 'requests' as const,
			trendValue: overview?.total_requests,
			change: periodChange(overview?.total_requests, before?.requests),
		},
		{
			label: 'Failed for good',
			value: overview ? formatShare(lost, overview.total_requests) : '--',
			subtitle: overview
				? `${formatCount(lost)} of ${formatCount(overview.failed_count)} failed · ${formatCount(failed.retried)} served on a retry`
				: undefined,
			icon: 'errorCircle' as const,
			valueColor: overview && overview.total_requests > 0 && lost / overview.total_requests > 0.05 ? 'var(--error)' : undefined,
			trendValue: overview && overview.total_requests > 0 ? lost / overview.total_requests : undefined,
			change:
				overview && before
					? rateChange(
							{ part: lost, whole: overview.total_requests },
							{ part: before.errors, whole: before.requests },
						)
					: null,
			href: attention ? drillHref(attention.errors.drill_down) : undefined,
		},
		{
			label: 'Active users',
			value: overview ? formatCount(overview.active_users) : '--',
			subtitle: 'with a request in the period',
			icon: 'users' as const,
			trendValue: overview?.active_users,
			change: periodChange(overview?.active_users, before?.active_users),
			href: '/dashboard/users',
		},
	]);

	const buckets = $derived(timeseries?.buckets ?? []);
	const volumeRows = $derived<ChartRow[]>(
		buckets.map((b) => ({
			timestamp: new Date(b.bucket_start),
			llm: b.llm_count,
			mcp: b.mcp_count,
			web: b.web_count,
			a2a: b.a2a_count,
			total: b.llm_count + b.mcp_count + b.web_count + b.a2a_count,
			...b.failures,
		})),
	);
	const VOLUME_SERIES: ChartSeries[] = [
		{ key: 'llm', label: 'LLM', color: 'var(--chart-2)', mark: 'column' },
		{ key: 'mcp', label: 'MCP', color: 'var(--chart-3)', mark: 'column' },
		{ key: 'web', label: 'Web', color: 'var(--chart-4)', mark: 'column' },
		{ key: 'a2a', label: 'A2A', color: 'var(--chart-5)', mark: 'column' },
		{ key: 'total', label: 'All requests', color: 'var(--text-secondary)', tooltipOnly: true },
	];
	// On a scale of their own: beside the volume, a few failures in a hundred
	// requests are a flat line.
	const FAILED_SERIES: ChartSeries[] = [
		...FAILURE_CLASSES.map((c): ChartSeries => ({ key: c, label: failureLabel(c), color: failureColor(c), mark: 'column' })),
		{ key: 'total', label: 'Of all requests', color: 'var(--text-secondary)', tooltipOnly: true },
	];
	const partialLastLlm = $derived(trailingIncomplete(llmBucketStarts, llmBucketSecs / 3600));
	const partialLastMcp = $derived(trailingIncomplete(mcpBucketStarts, mcpBucketSecs / 3600));
	const partialLastA2a = $derived(trailingIncomplete(a2aBucketStarts, a2aBucketSecs / 3600));
	/** A list row's trend, when the sparkline read carried it. */
	const spark = (values: number[] | undefined, partialLast: boolean, name: string) =>
		values ? { values, partialLast, title: `${name}: requests over the period` } : undefined;

	function formatRelTime(iso: string): string {
		const d = new Date(iso);
		const diffMs = Date.now() - d.getTime();
		const mins = Math.floor(diffMs / 60000);
		if (mins < 1) return 'just now';
		if (mins < 60) return `${mins}m ago`;
		const hrs = Math.floor(mins / 60);
		if (hrs < 24) return `${hrs}h ago`;
		return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
	}

	// Severity → token-based dot colour (0 info, 1 warning, 2 critical).
	function severityDot(sev: number): string {
		if (sev >= 2) return 'bg-(--error)';
		if (sev === 1) return 'bg-(--warning)';
		return 'bg-(--accent)';
	}
	function severityLabel(sev: number): string {
		return sev >= 2 ? 'Critical' : sev === 1 ? 'Warning' : 'Info';
	}

	// Deep-link a notification to where the operator acts on it.
	function notificationHrefFor(n: NotificationItem): string {
		if (n.kind === 'access_requested') return thref(slug, '/access-requests');
		switch (n.target_kind) {
			case 'session':
				return n.target_id ? thref(slug, `/sessions/${n.target_id}`) : thref(slug, '/sessions');
			// Keys and users are both managed on the /users inventory page (no
			// per-user / per-key detail route); workspaces have a detail page. A
			// key coming due opens the list the "Expiring keys" tile opens.
			case 'api_key':
			case 'automation_key':
				if (n.kind === 'key_maker_left') return makerLeftHref;
				return n.kind === 'credential_expiring' ? expiringHref : thref(slug, '/users');
			case 'user':
				return thref(slug, '/users');
			case 'workspace':
				return n.target_id ? thref(slug, `/workspaces/${n.target_id}`) : thref(slug, '/workspaces');
			// Upstream-health alarm: the upstream servers are managed on the LLM
			// gateways page (no per-server detail route — target_id is informational).
			case 'upstream_server':
				return thref(slug, '/gateways/llm');
			// An MCP server every call fails on: its settings are on the MCP
			// page's upstream tab, where its card names what is missing.
			case 'mcp_upstream_server':
				return thref(slug, '/gateways/mcp?tab=upstream-servers');
			// Guardrail-detection alarm: focus the exact flagged request when known
			// (a `request_id` deep-link bypasses the /audit period window so the row is
			// always shown); otherwise fall back to the interleaved filtered list (no
			// `kind`, so both web observe-scan and LLM inbound fold-back rows show).
			case 'guardrail':
				return thref(
					slug,
					n.target_id
						? requestHref(n.target_id)
						: auditHref({ has_guardrail: 'true', ...linkWorkspace }) // drilldown-ok: a notification, no figure: every flagged row of the workspaces
				);
			// A model of the experts fails: both defaults are set where they are defined.
			case 'agent_experts':
			case 'expert_questions':
				return thref(slug, '/experts?tab=experts');
			// Org-total budget ceiling: the scope IS the tenant, so there is no
			// per-row detail to open — the cap is edited on the settings page's
			// Budget tab, which the `?tab=` deep-link selects directly.
			case 'tenant':
				return thref(slug, '/settings?tab=budget');
			default:
				return thref(slug, '/dashboard');
		}
	}
</script>

<DashboardScaffold title="Overview" subtitle="What needs you, what it costs, and who uses it">
	<!-- Attention queue: the tiles linking the operator to where they can act.
	     Counts come from /analytics/cross/attention over the header period, like
	     every other panel of the page; the tiles that are not about the period
	     say what they cover instead (keys expiring ahead, the current
	     budget day/month, upstream health now). Each tile shows a ↑/↓ chip
	     inline with the number when the count moved in the latest refresh. -->
	<MetricGrid class="mb-8">
		<AttentionCard
			{loading}
			label="Found in sessions"
			period={attentionPeriod}
			count={attention?.alerts.total}
			severity={alertsSeverity}
			subtitle={alertsSubtitle}
			icon="alert"
			href={alertsHref}
		/>
		<AttentionCard
			{loading}
			label="Access requests"
			period="now"
			count={attention?.access_requests.pending}
			severity={attention && attention.access_requests.pending > 0 ? 'warning' : 'ok'}
			subtitle={attention?.access_requests.oldest ? `oldest ${formatRelTime(attention.access_requests.oldest)}` : undefined}
			icon="bell"
			href={thref(slug, '/access-requests')}
		/>
		<AttentionCard
			{loading}
			label="Upstream health"
			period="now"
			count={upstreams?.count}
			severity={upstreams?.severity ?? 'ok'}
			subtitle={upstreams?.subtitle}
			icon="edge"
			href={thref(slug, upstreams?.href ?? '/dashboard/servers')}
		/>
		<AttentionCard
			{loading}
			label="Blocked tools"
			period={attentionPeriod}
			count={attention?.blocked.total}
			severity={blockedSeverity}
			subtitle={blockedSubtitle}
			icon="blocked"
			href={attention ? thref(slug, drillHref(attention.blocked.drill_down)) : undefined}
		/>
		<AttentionCard
			{loading}
			label="Guardrail"
			period={attentionPeriod}
			count={attention?.guardrail.total}
			severity={guardrailSeverity}
			subtitle={guardrailSubtitle}
			icon="shield"
			href={attention ? thref(slug, drillHref(attention.guardrail.drill_down)) : undefined}
		/>
		<AttentionCard
			{loading}
			label="Expiring keys"
			period={attention ? `<${attention.expiry_window_days}d` : ''}
			count={attention?.expiring.total}
			severity={expiringSeverity}
			subtitle={expiringSubtitle}
			icon="clock"
			iconTone="warning"
			href={expiringHref}
		/>
		{#if attention && attention.keys_of_left_makers > 0}
			<AttentionCard
				{loading}
				label="Keys of people who left"
				period="now"
				count={attention.keys_of_left_makers}
				severity="warning"
				subtitle="rotate or revoke"
				icon="key"
				iconTone="warning"
				href={makerLeftHref}
			/>
		{/if}
		<AttentionCard
			{loading}
			label="Budgets at risk"
			period="now"
			count={attention ? attention.budget.breached + attention.budget.approaching : undefined}
			severity={budgetSeverity}
			subtitle={budgetSubtitle}
			icon="cost"
			href={budgetHref}
		/>
	</MetricGrid>
	<FormError message={attentionError} class="mb-4" />

	<FormError message={overviewError} class="mb-4" />
	<MetricGrid class="mb-6">
		{#each headline as card (card.label)}
			<MetricCard {loading} {period} {...card} />
		{/each}
	</MetricGrid>

	<!-- Trend -->
	<div class="mb-6">
		{#if timeseriesError}
			<div class="mb-3"><Callout severity="error" title={timeseriesError} /></div>
		{/if}
		{#if timeseries || !timeseriesError}
			<div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
				<div class="lg:col-span-2 min-w-0">
					<TimeSeriesChart
						title="Requests"
						{loading}
						emptyText="No requests in this period"
						rows={volumeRows}
						series={VOLUME_SERIES}
						formatY={formatCount}
						bucketSecs={timeseries?.bucket_secs}
						unit="count"
					/>
				</div>
				<TimeSeriesChart
					title="Failed requests"
					{loading}
					rows={volumeRows}
					series={FAILED_SERIES}
					formatY={formatCount}
					bucketSecs={timeseries?.bucket_secs}
					emptyText="Nothing failed in this period"
					unit="count"
				/>
			</div>
		{/if}
		{#if overview && overview.failed_count > 0}
			<div class="mt-6">
				<FailurePanel
					shares={overview.failures}
					saved={overview.saved_by_failover}
					{loading}
					period={consoleScope.periodDays}
					href={(d) => drillLink(d)}
				/>
			</div>
		{/if}
		{#if cacheActive && cache?.savings?.net_saved !== 0}
			<a
				href={thref(slug, '/dashboard/llm')}
				class="inline-block mt-2 text-xs hover:underline"
				style="color: {cacheNetColor};"
			>
				{cache?.savings
					? cache.savings.net_saved < 0
						? `The response cache cost ${formatCost(-cache.savings.net_saved, cache.savings.currency)} more than it saved`
						: `The response cache saved ${formatCost(cache.savings.net_saved, cache.savings.currency)}`
					: 'Response cache: results in several currencies'} →
			</a>
		{/if}
	</div>

	<!-- Where requests go, one list per protocol -->
	<div class="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
		<BreakdownPanel
			title="Top LLM Servers"
			subtitle="By cost"
			action="View all"
			actionHref="/dashboard/servers"
			{loading}
			error={llmError}
			emptyMessage="No LLM traffic in this period."
			items={topLlmUpstreams}
			period={consoleScope.periodDays}
			getKey={(u) => u.key}
			getValue={(u) => amountBeside(u.spend, topLlmUpstreams.find((x) => x.spend)?.spend)}
			getRow={(u) => ({
				label: u.key,
				value: formatSpend(u.spend),
				meta: [{ text: `${formatCount(u.requests)} req` }, { text: u.error_count > 0 ? `${formatShare(u.error_count, u.requests)} failed for good` : '', accent: 'var(--error)' }],
				spark: spark(llmSparklines[u.key], partialLastLlm, u.key),
				href: u.server_id ? `/dashboard/servers/${u.server_id}` : undefined,
				mono: true,
				barColor: 'var(--chart-2)',
			})}
		/>
		<BreakdownPanel
			title="Top MCP Servers"
			subtitle="By calls"
			action="View all"
			actionHref="/dashboard/mcp"
			{loading}
			error={mcpError}
			emptyMessage="No MCP traffic in this period."
			items={topMcpUpstreams}
			period={consoleScope.periodDays}
			getKey={(u) => u.key}
			getValue={(u) => u.call_count}
			getRow={(u) => ({
				label: mcpUpstreamLookup[u.key]?.name ?? u.key.slice(0, 8),
				...callRow({ calls: u.call_count, errors: u.error_count, p95_ms: u.p95_latency_ms }, 'count'),
				spark: spark(mcpSparklines[u.key], partialLastMcp, mcpUpstreamLookup[u.key]?.name ?? u.key),
				href: drillLink(u.drill_down),
				mono: true,
				barColor: 'var(--chart-3)',
			})}
		/>
		<BreakdownPanel
			title="Top A2A Agents"
			subtitle="By calls"
			action="View all"
			actionHref="/dashboard/a2a"
			{loading}
			error={a2aError}
			emptyMessage="No agent-to-agent traffic in this period."
			items={topA2aAgents}
			period={consoleScope.periodDays}
			getKey={(u) => u.key}
			getValue={(u) => u.call_count}
			getRow={(u) => ({
				label: u.key,
				...callRow({ calls: u.call_count, errors: u.error_count, p95_ms: u.p95_latency_ms }, 'count'),
				spark: spark(a2aSparklines[u.key], partialLastA2a, u.key),
				href: drillLink(u.drill_down),
				mono: true,
				barColor: 'var(--chart-5)',
			})}
		/>
	</div>

	<!-- Notifications feed — budget crossings, major session alerts, expiring
	     keys. Workspace-scoped (like the attention tiles), newest first. -->
	<Panel
		title="Notifications"
		subtitle="Attention feed · latest"
		loading={loading && notifications.length === 0}
		error={notificationsError}
		empty={!loading && notifications.length === 0}
		emptyMessage="No notifications — budgets, alerts, and expiring keys are all clear."
	>
		<ul class="divide-y divide-(--border) -mx-5 -my-5">
			{#each notifications as n (n.id)}
				<li>
					<a
						href={notificationHrefFor(n)}
						class="flex items-center gap-3 px-5 py-2.5 hover:bg-(--bg-elevated) transition-colors"
					>
						<span
							class="w-2 h-2 rounded-full shrink-0 {severityDot(n.severity)}"
							title={severityLabel(n.severity)}
						></span>
						<span class="text-xs text-(--text-secondary) tabular-nums w-16 shrink-0">
							{formatRelTime(n.created_at)}
						</span>
						<span class="flex-1 min-w-0">
							<span class="block text-sm text-(--text-primary) truncate">{n.title}</span>
							<span class="block text-xs text-(--text-secondary) truncate">{n.summary}</span>
						</span>
					</a>
				</li>
			{/each}
		</ul>
	</Panel>

</DashboardScaffold>
