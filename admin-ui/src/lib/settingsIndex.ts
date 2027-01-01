/**
 * Where each setting of the console is, for Ctrl+K: the page, its tab, and the
 * words it stands under. A setting is found on its page by those words
 * (`settingSpot.ts`), so a label is never written twice.
 *
 * INVARIANT: every tab of a page below, and every setting its tabs show, is here:
 * `settingsIndex.test.ts` reads the pages.
 */
import { accountingCurrency } from '#lib/currency.svelte.js';
import { m } from '#lib/paraglide/messages.js';
import { settingsTabs } from '#lib/settingsTabs.js';

type Text = () => string;
interface TabPlace {
	id: string;
	label: Text;
	/** What the tab holds: headings and settings, in the words they carry there. */
	holds?: readonly Text[];
	/** Things made on the tab, by a name the page itself does not write. */
	made?: readonly Text[];
}
export interface PagePlace {
	/** The entry of the menu it stands under: who has that has this. */
	menu: string;
	/** The page, where it is not the entry itself. */
	page?: string;
	/** What that page is, after the entry's name. */
	named?: Text;
	/** `null` for the Settings page: its tabs go by viewer (`settingsTabs.ts`). */
	tabs: readonly TabPlace[] | null;
	/** What a page without tabs holds. */
	holds?: readonly Text[];
}

/** What each tab of the Settings page holds. */
export const SETTINGS_HOLD: Readonly<Record<ReturnType<typeof settingsTabs>[number]['id'], readonly Text[]>> = {
	system: [m.settings_rt_edges, m.settings_rt_edge_config, m.settings_rt_cas, m.settings_rt_admin_api, m.settings_rt_secrets],
	egress: [],
	'secret-stores': [],
	storage: [],
	defaults: [m.settings_url_title, m.settings_url_proxy, m.settings_url_admin, m.settings_url_api],
	budget: [
		m.settings_budget_title,
		() => m.settings_budget_daily({ currency: accountingCurrency() }),
		() => m.settings_budget_monthly({ currency: accountingCurrency() }),
		m.settings_budget_over, m.settings_budget_alert_title, m.settings_budget_alert_level, m.settings_loop_guard_title,
	],
	notifications: [m.notify_title],
	accounting: [m.settings_acc_currency, m.settings_acc_in_use, m.settings_acc_table],
	proxy: [m.settings_proxy_title, m.settings_proxy_healing, m.settings_proxy_debug, m.settings_proxy_idle],
	scripts: [m.settings_script_title],
	'audit-retention': [
		m.settings_audit_config, m.settings_audit_logging, m.settings_audit_content, m.settings_audit_blobs, m.settings_audit_keep,
		m.settings_audit_max_media, m.settings_audit_once,
	],
	agents: [
		m.settings_agent_title, m.settings_agent_enable, m.settings_agent_interval, m.settings_agent_cooldown, m.settings_agent_window,
	],
	cache: [
		m.settings_cache_presets, m.settings_cache_tenant, m.settings_cache_enabled, m.settings_cache_max, m.settings_cache_alias,
		m.settings_cache_time, m.settings_cache_stored,
	],
	priority: [m.settings_qos_title, m.settings_qos_classes, m.settings_qos_any, m.settings_qos_tool_keys, m.settings_qos_auto_keys],
};

export const PLACES: readonly PagePlace[] = [
	{ menu: '/settings', tabs: null },
	{
		menu: '/policy',
		tabs: [
			{ id: 'profiles', label: m.common_profiles },
			{ id: 'field-profiles', label: m.tool_policy_tab_fields },
		],
	},
	{
		menu: '/guardrail',
		tabs: [
			{ id: 'profiles', label: m.common_profiles },
			{ id: 'definitions', label: m.guardrail_tab_definitions, holds: [m.decision_default, m.detector_list_title] },
		],
	},
	{
		menu: '/transforms',
		tabs: [
			{ id: 'profiles', label: m.common_profiles },
			{ id: 'request', label: m.common_request, made: [m.transform_programs_request] },
			{ id: 'response', label: m.transform_response, made: [m.transform_programs_response] },
		],
	},
	{
		menu: '/experts',
		tabs: [
			{ id: 'profiles', label: m.common_profiles },
			{ id: 'experts', label: m.guardrail_tab_definitions, holds: [m.expert_defaults_title, m.expert_defaults_decision] },
			{ id: 'prompts', label: m.expert_tab_prompts },
		],
	},
	{
		menu: '/client-access',
		page: '/client-access/profiles/shared',
		named: m.nav_palette_default_profile,
		tabs: [
			{ id: 'clients', label: m.clients_page_title },
			{
				id: 'sandbox',
				label: m.client_access_tab_sandbox,
				holds: [
					m.client_access_network, m.client_net_preset_title, m.client_access_own_profiles, m.client_access_show_profiles,
					m.client_access_require_sandbox, m.client_access_container, m.default_image_title, m.sandbox_req_title,
					m.sandbox_req_run_hours, m.sandbox_req_sign_in_hours, m.client_access_no_keys,
				],
			},
			{
				id: 'pages',
				label: m.client_access_tab_pages,
				holds: [
					m.client_access_hide_sessions, m.client_access_hide_requests, m.client_access_hide_activity, m.client_access_alerts,
					m.client_access_export, m.client_access_names, m.client_access_cli_update,
				],
			},
		],
	},
	{
		menu: '/skills',
		tabs: [
			{ id: 'profiles', label: m.skills_tab_profiles },
			{ id: 'library', label: m.skills_tab_library },
			{ id: 'mcp', label: m.skills_tab_mcp },
			{ id: 'blocked', label: m.skills_tab_blocked },
		],
	},
	{
		menu: '/export',
		tabs: [
			{ id: 'profiles', label: m.common_profiles },
			{ id: 'destinations', label: m.export_tab_products },
			{ id: 'deliveries', label: m.export_tab_deliveries },
		],
	},
	{
		menu: '/access-requests',
		tabs: [
			{ id: 'open', label: m.access_req_tab_open },
			{ id: 'answered', label: m.access_req_tab_all },
		],
	},
	{
		menu: '/clients',
		tabs: [
			{ id: 'detection', label: m.clients_tab_detection },
			{ id: 'profiles', label: m.common_profiles },
			{ id: 'cli-sessions', label: m.clients_tab_cli_sessions },
		],
	},
	{
		menu: '/gateways/llm',
		tabs: [
			{ id: 'downstream', label: m.llm_tab_downstream },
			{ id: 'upstream', label: m.llm_tab_upstream, holds: [m.common_servers, m.common_models, m.llm_catalog], made: [m.nav_palette_model_presets] },
			{ id: 'passthrough', label: m.llm_tab_passthrough },
		],
	},
	{
		menu: '/gateways/mcp',
		tabs: [
			{ id: 'endpoints', label: m.mcp_endpoints },
			{ id: 'oauth', label: () => 'OAuth' /* i18n-ok: the name of a protocol */, holds: [m.mcp_clients_title, m.mcp_cimd_title] },
			{ id: 'upstream-servers', label: m.mcp_tab_upstreams },
			{ id: 'catalog', label: m.mcp_tab_catalog },
			{ id: 'tokens', label: m.mcp_tab_tokens },
			{
				id: 'web',
				label: m.mcp_tab_web,
				holds: [m.mcp_web_backend_title, m.mcp_web_limits_title, m.mcp_web_lists_title, m.mcp_web_loop_title, m.mcp_web_test_title],
			},
		],
	},
	{
		menu: '/auth',
		tabs: [
			{
				id: 'settings',
				label: m.common_settings,
				holds: [
					m.auth_mode_title, m.auth_register_title, m.auth_oidc_title, m.auth_oidc_issuer, m.auth_oidc_client_id,
					m.auth_oidc_client_secret, m.auth_oidc_scopes, m.auth_oidc_response_mode, m.auth_oidc_domains, m.auth_claims_title,
					m.auth_claims_groups, m.auth_claims_email, m.auth_unverified_label, m.auth_admin_group_title, m.auth_readonly_group_title,
					m.auth_delegate_title, m.auth_delegate_label, m.auth_sync_title, m.auth_cimd_title, m.auth_cimd_label,
				],
			},
			{ id: 'accounts', label: m.auth_tab_accounts },
			{ id: 'service-accounts', label: m.auth_tab_service_accounts },
			{ id: 'apps', label: m.auth_tab_apps },
		],
	},
	{
		menu: '/admin-audit',
		tabs: [
			{ id: 'admin', label: m.admin_audit_plane_admin },
			{ id: 'portal', label: m.admin_audit_plane_portal },
			{ id: 'security', label: m.admin_audit_plane_security },
		],
	},
	{
		menu: '/admin/appliance',
		tabs: [
			{
				id: 'management',
				label: m.appliance_tab_management,
				holds: [m.appliance_software, m.appliance_network, m.appliance_net_addressing, m.appliance_net_ip, m.appliance_net_gateway, m.appliance_net_dns, m.appliance_power],
			},
			{ id: 'backup', label: m.appliance_backup, holds: [m.appliance_bk_destination, m.appliance_bk_recipients, m.appliance_bk_profile, m.appliance_bk_retention, m.appliance_bk_schedule_label] },
		],
	},
];

/** One thing Ctrl+K opens. */
export interface Destination {
	/** Unique among them. */
	id: string;
	label: string;
	/** Where it is: the page, then its tab. */
	within: string;
	/** Tenant-relative. */
	href: string;
	/** The entry of the menu it stands under. */
	menu: string;
	/** The words to look for once the page is open; the page alone otherwise. */
	spot?: string;
}

/** Every tab and setting of the pages in `menu` (their names by href). */
export function settingsFor(menu: ReadonlyMap<string, string>, viewer: { isSystemTenant: boolean; isSuperAdmin: boolean }): Destination[] {
	return PLACES.flatMap((place) => {
		const name = menu.get(place.menu);
		if (name === undefined) return [];
		const where = place.named ? `${name} › ${place.named()}` : name;
		const page = place.page ?? place.menu;
		const tabs = place.tabs
			? place.tabs.map((t) => ({ id: t.id, label: t.label(), holds: t.holds ?? [], made: t.made ?? [] }))
			: settingsTabs(viewer).map((t) => ({ ...t, holds: SETTINGS_HOLD[t.id], made: [] }));
		return tabs.flatMap((tab): Destination[] => {
			const href = `${page}?tab=${tab.id}`;
			const at = { href, menu: place.menu, within: `${where} › ${tab.label}` };
			const item = (text: Text, seen: boolean): Destination => ({ ...at, id: `${href}#${text()}`, label: text(), ...(seen && { spot: text() }) });
			return [
				{ ...at, id: href, label: tab.label, within: where },
				...tab.holds.map((t) => item(t, true)),
				...tab.made.map((t) => item(t, false)),
			];
		});
	});
}
