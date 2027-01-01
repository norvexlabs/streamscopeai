import { describe, expect, it } from 'vitest';
import { channelScope, kindOptions, notificationHref } from './notifications.js';

const of = (kind: string, target_kind: string | null, target_id: string | null = null) => notificationHref('acme', { kind, target_kind, target_id });

describe('notificationHref', () => {
  it('opens what the notification is about', () => {
    expect(of('session_major_alert', 'session', 's1')).toBe('/t/acme/sessions/s1');
    expect(of('credential_expiring', 'api_key', 'k1')).toBe('/t/acme/users?status=expiring');
    expect(of('key_maker_left', 'api_key', 'k1')).toBe('/t/acme/users?status=maker_left');
    expect(of('credential_expiring', 'upstream_server', 'u1')).toBe('/t/acme/gateways/llm/servers/u1');
    expect(of('upstream_unhealthy', 'upstream_server', 'u1')).toBe('/t/acme/gateways/llm');
    expect(of('appliance_upgrade_available', 'appliance')).toBe('/t/acme/admin/appliance');
  });
  it('opens the dashboard for a target it does not know', () => {
    expect(of('edge_sync_rows_dropped', null)).toBe('/t/acme/dashboard');
    expect(of('new_kind', 'new_target', 'x')).toBe('/t/acme/dashboard');
  });
});

describe('channelScope', () => {
  const all = { min_severity: 0, notification_kinds: null, workspace_ids: null, organisation_wide: true };
  it('says only what narrows the channel', () => {
    expect(channelScope(all)).toBe('Every severity');
    expect(channelScope({ ...all, min_severity: 2, notification_kinds: ['budget_breach'] })).toBe('Critical only · 1 kind');
    expect(channelScope({ ...all, workspace_ids: ['a', 'b'] })).toBe('Every severity · 2 workspaces · whole organisation');
    expect(channelScope({ ...all, workspace_ids: ['a'], organisation_wide: false })).toBe('Every severity · 1 workspace');
  });
  it('offers each kind once', () => {
    const kinds = kindOptions();
    expect(new Set(kinds.map((k) => k.value)).size).toBe(kinds.length);
    expect(kinds.some((k) => k.value === 'appliance_upgrade_available')).toBe(false);
  });
});
