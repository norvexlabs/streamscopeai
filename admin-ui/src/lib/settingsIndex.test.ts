import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import en from '../../messages/en.json';
import { adminNav } from './nav.js';
import { PLACES, settingsFor, SETTINGS_HOLD } from './settingsIndex.js';
import { settingsTabs } from './settingsTabs.js';

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
const text = (key: string): string => (en as Record<string, string>)[key];
/** A message as the index shows it, its `{params}` left out of the comparison. */
const bare = (s: string) => s.replace(/\{[^}]*\}|\(\w{3}\)/g, '').replace(/[()]/g, '').trim();

const leaves = adminNav.flatMap((c) => c.items.flatMap((i) => (i.kind === 'subtree' ? i.children : [i])));
const menu = new Map(leaves.map((l) => [l.href, l.label]));
const tenant = { isSystemTenant: false, isSuperAdmin: false };

/** Where the tabs of each page are written. */
const PAGES: Record<string, string> = {
	'/policy': '../routes/t/[slug]/policy/+page.svelte',
	'/guardrail': '../routes/t/[slug]/guardrail/+page.svelte',
	'/transforms': '../routes/t/[slug]/transforms/+page.svelte',
	'/experts': '../routes/t/[slug]/experts/+page.svelte',
	'/client-access': './components/clients/ClientAccessEditor.svelte',
	'/skills': '../routes/t/[slug]/skills/+page.svelte',
	'/export': '../routes/t/[slug]/export/+page.svelte',
	'/access-requests': '../routes/t/[slug]/access-requests/+page.svelte',
	'/clients': '../routes/t/[slug]/clients/+page.svelte',
	'/gateways/llm': '../routes/t/[slug]/gateways/llm/+page.svelte',
	'/gateways/mcp': '../routes/t/[slug]/gateways/mcp/+page.svelte',
	'/auth': '../routes/t/[slug]/auth/+page.svelte',
	'/admin-audit': '../routes/t/[slug]/admin-audit/+page.svelte',
	'/admin/appliance': '../routes/t/[slug]/admin/appliance/+page.svelte',
};

/** What a tab shows is written here, and these labels in it are no setting of the tab:
 *  the fields of a dialog, or a heading that repeats the tab's name. A component that
 *  writes several tabs is read from the tab's own mark to the next one's. */
const FILES: [menu: string, tab: string, file: string, not: string[], from?: string, to?: string][] = [
	['/settings', 'system', 'settings/AdvancedSettingsSection', []],
	['/settings', 'defaults', 'settings/DefaultsSettingsSection', []],
	['/settings', 'budget', 'settings/BudgetSettingsSection', []],
	['/settings', 'notifications', 'settings/NotificationSettingsSection', ['common_name', 'common_type', 'common_address', 'notify_severity', 'notify_every_kind', 'notify_every_workspace', 'notify_organisation', 'common_on']],
	['/settings', 'accounting', 'settings/AccountingSettingsSection', ['settings_tab_accounting']],
	['/settings', 'proxy', 'settings/ProxySettingsSection', []],
	['/settings', 'scripts', 'settings/ScriptSettingsSection', []],
	['/settings', 'audit-retention', 'settings/AuditRetentionSettingsSection', []],
	// The two hours show once the switch above them is on.
	['/settings', 'agents', 'settings/AgentSettingsSection', ['settings_agent_window_start', 'settings_agent_window_end']],
	['/settings', 'cache', 'settings/CacheSettingsSection', ['settings_tab_cache', 'common_name', 'common_mode', 'settings_cache_lifetime', 'settings_cache_threshold', 'settings_cache_shared_with']],
	['/settings', 'priority', 'settings/QosSettingsSection', ['common_name', 'common_description', 'settings_qos_rank', 'settings_qos_saturation', 'settings_qos_wait_label', 'settings_qos_move']],
	['/guardrail', 'definitions', 'guardrail/DefaultDecisionModel', []],
	['/guardrail', 'definitions', 'guardrail/DetectorsSection', []],
	['/experts', 'experts', 'experts/DefaultModels', []],
	['/gateways/mcp', 'web', 'mcp/WebSettingsForm', ['mcp_web_backend', 'mcp_web_endpoint', 'mcp_web_market', 'mcp_web_key_new', 'mcp_web_key']],
	['/auth', 'settings', 'auth/AuthSettingsTab', []],
	['/client-access', 'clients', 'clients/ClientAccessEditor', [], "tab.current === 'clients'}", "tab.current === 'pages'}"],
	['/client-access', 'pages', 'clients/ClientAccessEditor', [], "tab.current === 'pages'}", '{:else}\n    <div class="card p-5'],
	['/client-access', 'sandbox', 'clients/ClientAccessEditor', [], '{:else}\n    <div class="card p-5', ''],
	['/client-access', 'sandbox', 'clients/PresetsEditor', []],
	['/client-access', 'sandbox', 'clients/SandboxRequirementEditor', []],
];

function holds(menuHref: string, tab: string): string[] {
	const place = PLACES.find((p) => p.menu === menuHref);
	const texts = menuHref === '/settings'
		? SETTINGS_HOLD[tab as keyof typeof SETTINGS_HOLD]
		: (place?.tabs ?? []).filter((t) => t.id === tab).flatMap((t) => t.holds ?? []);
	return texts.map((t) => bare(t()));
}

/** The headings and labels a component writes, by message. */
function labelled(source: string): string[] {
	const found = source.matchAll(/<h[234]\b[^>]*>\s*\{m\.(\w+)\(|<(?:FormField|ToggleSetting)\b[^>]*?label=\{m\.(\w+)\(/g);
	return [...found].map((f) => f[1] ?? f[2]);
}

describe('the index of the settings', () => {
	it('has_every_tab_of_every_page_under_its_own_name', () => {
		for (const place of PLACES) {
			if (!place.tabs) continue;
			const source = read(PAGES[place.menu]);
			const written = [...source.matchAll(/\{ id: '([\w-]+)', label: (?:m\.(\w+)\(\)|'(\w+)')/g)].map((t) => [t[1], t[3] ?? text(t[2])]);
			expect(written.length, place.menu).toBeGreaterThan(1);
			expect(place.tabs.map((t) => [t.id, t.label()]), place.menu).toEqual(written);
		}
	});

	it('has_every_page_whose_tabs_the_address_names', () => {
		for (const [href, file] of Object.entries(PAGES)) expect(PLACES.some((p) => p.menu === href), file).toBe(true);
		for (const place of PLACES) expect(menu.has(place.menu), place.menu).toBe(true);
	});

	it.each(FILES)('has_the_settings_of_%s_%s_in_%s', (href, tab, file, not, from = '', to = '') => {
		const source = read(`./components/${file}.svelte`);
		const start = source.indexOf(from);
		const end = to ? source.indexOf(to, start) : source.length;
		expect(start >= 0 && end > start, 'the marks of the tab').toBe(true);
		const labels = labelled(source.slice(start, end)).filter((k) => !not.includes(k));
		const held = holds(href, tab);
		expect(labels.filter((k) => !held.includes(bare(text(k)))).map(text)).toEqual([]);
	});

	it('shows_only_what_the_viewer_has', () => {
		const seen = settingsFor(menu, tenant);
		expect(seen.some((d) => d.href === '/settings?tab=cache' && d.label === 'Cache presets')).toBe(true);
		expect(seen.some((d) => d.href === '/settings?tab=system')).toBe(false);
		expect(settingsFor(new Map([['/settings', 'Settings']]), { isSystemTenant: true, isSuperAdmin: true }).map((d) => d.href)).toContain('/settings?tab=egress');
		expect(settingsFor(new Map(), tenant)).toEqual([]);
	});

	it('names_each_place_once', () => {
		const ids = settingsFor(menu, tenant).map((d) => d.id);
		expect(ids.filter((id, at) => ids.indexOf(id) !== at)).toEqual([]);
	});
});

describe('the tabs of Settings', () => {
	it('are_the_platform_s_for_its_operator_and_the_organisation_s_for_the_others', () => {
		const ids = (isSystemTenant: boolean, isSuperAdmin: boolean) => settingsTabs({ isSystemTenant, isSuperAdmin }).map((t) => t.id);
		expect(ids(true, true)).toEqual(['system', 'egress', 'storage', 'defaults', 'secret-stores']);
		expect(ids(true, false)).toEqual(['defaults']);
		expect(ids(false, false)).not.toContain('system');
		expect(ids(false, true)).not.toContain('system');
		// An organisation's Settings opens on its own values.
		expect(ids(false, false)[0]).toBe('defaults');
		expect(ids(false, false)).toEqual(expect.arrayContaining(['cache', 'secret-stores']));
	});
});
