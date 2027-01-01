import type { components } from '#lib/generated/api-types.js';
import { requestHref } from '#lib/deeplinks.js';
import { m } from '#lib/paraglide/messages.js';
import { thref } from '#lib/tenant.js';

export type NotificationItem = components['schemas']['NotificationItem'];
export type NotificationKind = components['schemas']['NotificationKind'];
export type NotificationChannel = components['schemas']['NotificationChannel'];
type ChannelKind = components['schemas']['ChannelKind'];

/** Every kind of notification an organisation can be sent, the way it is said to
 *  a person. A kind the API adds does not compile until it is named here. The one
 *  about the appliance goes to the platform's administrators alone. */
const KINDS: Record<Exclude<NotificationKind, 'appliance_upgrade_available'>, () => string> = {
  budget_breach: m.notify_kind_budget_breach,
  budget_approaching: m.notify_kind_budget_approaching,
  session_major_alert: m.notify_kind_session,
  guardrail_detection: m.notify_kind_guardrail,
  upstream_unhealthy: m.notify_kind_upstream_down,
  upstream_recovered: m.notify_kind_upstream_up,
  mcp_upstream_unusable: m.notify_kind_mcp,
  credential_expiring: m.notify_kind_expiring,
  key_maker_left: m.notify_kind_maker_left,
  access_requested: m.notify_kind_access,
  agent_analysis_failing: m.notify_kind_analysis,
  edge_sync_rows_dropped: m.notify_kind_records_lost,
};

export const kindOptions = (): { value: NotificationKind; label: string }[] =>
  (Object.keys(KINDS) as (keyof typeof KINDS)[]).map((value) => ({ value, label: KINDS[value]() }));

// i18n-ok: product names
export const CHANNEL_KINDS: Record<ChannelKind, () => string> = { slack: () => 'Slack', mattermost: () => 'Mattermost', webhook: () => 'Webhook' };

/** What a channel is sent, in one line: "Warning and critical · 2 workspaces". */
export function channelScope(c: Pick<NotificationChannel, 'min_severity' | 'notification_kinds' | 'workspace_ids' | 'organisation_wide'>): string {
  const severity = [m.notify_from_info, m.notify_from_warning, m.notify_from_critical][c.min_severity]?.() ?? '';
  const parts = [severity];
  if (c.notification_kinds) parts.push(c.notification_kinds.length === 1 ? m.notify_kinds_one() : m.notify_kinds_other({ count: c.notification_kinds.length }));
  if (c.workspace_ids) {
    const n = c.workspace_ids.length;
    if (n > 0) parts.push(n === 1 ? m.notify_workspaces_one() : m.notify_workspaces_other({ count: n }));
    if (c.organisation_wide) parts.push(m.notify_scope_organisation());
  }
  return parts.join(' · ');
}

/** Where an administrator acts on a notification. */
export function notificationHref(slug: string, n: Pick<NotificationItem, 'kind' | 'target_kind' | 'target_id'>): string {
  if (n.kind === 'access_requested') return thref(slug, '/access-requests');
  switch (n.target_kind) {
    case 'session':
      return thref(slug, n.target_id ? `/sessions/${n.target_id}` : '/sessions');
    // Keys and users are both on the /users page: a key coming due opens the list
    // the "Expiring keys" tile opens.
    case 'api_key':
    case 'automation_key':
      if (n.kind === 'key_maker_left') return thref(slug, '/users?status=maker_left');
      return thref(slug, n.kind === 'credential_expiring' ? '/users?status=expiring' : '/users');
    case 'user':
      return thref(slug, '/users');
    case 'workspace':
      return thref(slug, n.target_id ? `/workspaces/${n.target_id}` : '/workspaces');
    case 'upstream_server':
      // A credential is replaced in the server's own settings.
      return thref(slug, n.kind === 'credential_expiring' && n.target_id ? `/gateways/llm/servers/${n.target_id}` : '/gateways/llm');
    case 'mcp_upstream_server':
      return thref(slug, '/gateways/mcp?tab=upstream-servers');
    // What a detector found: the latest request it found it in.
    case 'guardrail':
      return thref(slug, n.target_id ? requestHref(n.target_id) : '/dashboard/guardrail');
    // A model of the experts fails: both defaults are set where they are defined.
    case 'agent_experts':
    case 'expert_questions':
      return thref(slug, '/experts?tab=experts');
    // The organisation's own ceiling.
    case 'tenant':
      return thref(slug, '/settings?tab=budget');
    case 'appliance':
      return thref(slug, '/admin/appliance');
    default:
      return thref(slug, '/dashboard');
  }
}
