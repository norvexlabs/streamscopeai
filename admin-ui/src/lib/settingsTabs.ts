/** The tabs of the Settings page and who has them: read by the page and by Ctrl+K. */
import { m } from '#lib/paraglide/messages.js';

/** `system`: the platform's operator. `tenant`: an organization's. `operator`: both of these.
 *  `both`: every one of the two planes, a read-only account of the platform included. */
const TABS = [
	{ id: 'system', label: m.common_system, audience: 'system' },
	{ id: 'egress', label: m.settings_tab_egress, audience: 'system' },
	{ id: 'storage', label: m.settings_tab_database, audience: 'system' },
	{ id: 'defaults', label: m.settings_tab_defaults, audience: 'both' },
	{ id: 'budget', label: m.settings_tab_budget, audience: 'tenant' },
	{ id: 'notifications', label: m.settings_tab_notifications, audience: 'tenant' },
	{ id: 'accounting', label: m.settings_tab_accounting, audience: 'tenant' },
	{ id: 'proxy', label: m.settings_tab_proxy, audience: 'tenant' },
	{ id: 'scripts', label: m.settings_tab_scripts, audience: 'tenant' },
	{ id: 'audit-retention', label: m.settings_tab_audit_retention, audience: 'tenant' },
	{ id: 'agents', label: m.settings_tab_agent, audience: 'tenant' },
	{ id: 'cache', label: m.settings_tab_cache, audience: 'tenant' },
	{ id: 'priority', label: m.common_priority, audience: 'tenant' },
	{ id: 'secret-stores', label: m.settings_tab_secret_stores, audience: 'operator' },
] as const;

export type SettingsTab = (typeof TABS)[number]['id'];

/** The tabs the viewer has: those of the platform are its operator's alone. */
export function settingsTabs(viewer: { isSystemTenant: boolean; isSuperAdmin: boolean }): { id: SettingsTab; label: string }[] {
	return TABS.filter((t) => {
		if (t.audience === 'system') return viewer.isSystemTenant && viewer.isSuperAdmin;
		if (t.audience === 'operator') return !viewer.isSystemTenant || viewer.isSuperAdmin;
		return t.audience === 'both' || !viewer.isSystemTenant;
	}).map((t) => ({ id: t.id, label: t.label() }));
}
