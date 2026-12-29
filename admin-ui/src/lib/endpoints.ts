// Upstream servers and their replica endpoints: the decisions the pages make
// about them — which status an endpoint and a server show, what the dashboard's
// health tile says, where an endpoint moves in the order, what a membership
// cell says, and how a removal preview reads.
import type { components } from '#lib/generated/api-types.js';
import type { IconName, Tone } from '#lib/icons.js';
import { m } from '#lib/paraglide/messages.js';

type Endpoint = components['schemas']['EndpointResponse'];
type Cell = components['schemas']['MembershipCell'];
type Removal = components['schemas']['EndpointRemovalResponse'];

export type EndpointStatus = 'disabled' | 'breaker_open' | 'breaker_trial' | 'engine_silent' | 'discovery_failed' | 'healthy';

/** One status per endpoint, the one an operator must act on first: taken out
 *  by an operator, then taken out by a gateway's breaker — still cooling on
 *  some gateway, or on every one that holds it out already trying a request
 *  whose answer puts it back — then a failed discovery (traffic still flows —
 *  its models are kept), then healthy. */
export function endpointStatus(e: Pick<Endpoint, 'enabled' | 'health' | 'last_discovery'>): EndpointStatus {
  if (!e.enabled) return 'disabled';
  if (e.health.status === 'breaker_open') {
    return e.health.trial_gateways >= e.health.down_gateways ? 'breaker_trial' : 'breaker_open';
  }
  if (e.health.status === 'engine_silent') return 'engine_silent';
  if (e.last_discovery && !e.last_discovery.ok) return 'discovery_failed';
  return 'healthy';
}

/** How each status reads: an icon AND a word AND a tone, never colour alone. */
export const ENDPOINT_STATUS: Record<EndpointStatus, { label: string; icon: IconName; tone: Tone }> = {
  healthy: { get label() { return m.llm_endpoint_healthy(); }, icon: 'checkCircle', tone: 'success' },
  breaker_open: { get label() { return m.llm_endpoint_breaker_open(); }, icon: 'errorCircle', tone: 'error' },
  breaker_trial: { get label() { return m.llm_endpoint_breaker_trial(); }, icon: 'triangleAlert', tone: 'warning' },
  engine_silent: { get label() { return m.llm_endpoint_engine_silent(); }, icon: 'triangleAlert', tone: 'warning' },
  discovery_failed: { get label() { return m.llm_endpoint_discovery_failed(); }, icon: 'triangleAlert', tone: 'warning' },
  disabled: { get label() { return m.common_disabled(); }, icon: 'blocked', tone: 'neutral' },
};

type ServerHealth = components['schemas']['ServerHealth'];
type AttentionUpstreams = components['schemas']['AttentionUpstreams'];

/** How a server's health reads, as the connected gateways report it. */
export const SERVER_HEALTH: Record<ServerHealth, { label: string; icon: IconName; tone: Tone }> = {
  healthy: { get label() { return m.llm_endpoint_healthy(); }, icon: 'checkCircle', tone: 'success' },
  degraded: { get label() { return m.llm_endpoint_degraded(); }, icon: 'triangleAlert', tone: 'warning' },
  down: { get label() { return m.llm_endpoint_down(); }, icon: 'errorCircle', tone: 'error' },
  disabled: { get label() { return m.common_disabled(); }, icon: 'blocked', tone: 'neutral' },
};

/** Fleet order: the servers an operator must act on first — down, then
 *  degraded — then by traffic, busiest first, then by name. Disabled servers
 *  go last: they take no traffic by an operator's choice. */
export function fleetOrder<T extends { health: ServerHealth; requests: number; name: string }>(rows: readonly T[]): T[] {
  const rank: Record<ServerHealth, number> = { down: 0, degraded: 1, healthy: 2, disabled: 3 };
  return [...rows].sort(
    (a, b) => rank[a.health] - rank[b.health] || b.requests - a.requests || a.name.localeCompare(b.name),
  );
}

/** A pass-through (BYOK) server — or the provider linked to one — that is
 *  turned off. It does not exist for the gateway, so the console leaves it out
 *  wherever it would be used or granted; it is switched on from the Upstream
 *  list. */
export function isOffPassthrough(x: { byok: boolean; enabled: boolean }): boolean {
  return x.byok && !x.enabled;
}

/** Why a server reads the way it does, for its chip's tooltip. `null` when
 *  there is nothing to explain. */
export function serverHealthReason(s: { health: ServerHealth; endpoints_down: number; engines_silent: number }): string | null {
  switch (s.health) {
    case 'down':
      return m.llm_endpoint_reason_down();
    case 'degraded': {
      const parts: string[] = [];
      if (s.endpoints_down > 0) {
        parts.push(s.endpoints_down === 1 ? m.llm_endpoint_reason_endpoints_one() : m.llm_endpoint_reason_endpoints_other({ count: s.endpoints_down }));
      }
      if (s.engines_silent > 0) {
        parts.push(s.engines_silent === 1 ? m.llm_endpoint_reason_engines_one() : m.llm_endpoint_reason_engines_other({ count: s.engines_silent }));
      }
      return m.llm_endpoint_reason_degraded({ reasons: parts.join(' · ') });
    }
    case 'disabled':
      return m.llm_endpoint_reason_disabled();
    case 'healthy':
      return null;
  }
}

/** Whether a status is a breaker holding the endpoint out of rotation, a
 *  trial in flight included: the endpoint takes no traffic but that trial. */
export function isOutOfRotation(s: EndpointStatus): boolean {
  return s === 'breaker_open' || s === 'breaker_trial';
}

/** The tooltip of an endpoint a breaker holds out. */
export function breakerTitle(h: Pick<Endpoint['health'], 'down_gateways' | 'trial_gateways' | 'reason'>, since: string): string {
  const count = h.down_gateways;
  const out =
    h.trial_gateways === 0
      ? m.llm_endpoint_breaker_since({ count, since })
      : h.trial_gateways === count
        ? m.llm_endpoint_breaker_since_trial_all({ count, since })
        : m.llm_endpoint_breaker_since_trial({ count, since, trying: h.trial_gateways });
  return h.reason ? `${out} — ${h.reason}` : out;
}

/** What a server — or one of its endpoints — was actually sent: its attempts
 *  less the ones its pool refused. A refusal is not a failure, so a failure or
 *  wait share is taken over this, never over the attempts. An endpoint has no
 *  refusals (a refused attempt reached none), so its sent is its attempts. */
export function sentOf(t: { requests: number; refusals: number }): number {
  return Math.max(0, t.requests - t.refusals);
}

export type AttentionSeverity = 'critical' | 'warning' | 'info' | 'ok';

/** The dashboard's Upstream health tile. Critical while a server can serve
 *  nothing (every enabled endpoint out of rotation); a warning while one is
 *  degraded, capacity ran out, or an engine the gateway reads went quiet; ok
 *  otherwise. The count is the servers that are not whole. A single down server
 *  opens its own page — that is where the operator acts — anything else the
 *  fleet list. Paths are tenant-relative. */
export function upstreamAttention(u: AttentionUpstreams): {
  count: number;
  severity: AttentionSeverity;
  subtitle: string;
  href: string;
} {
  const severity: AttentionSeverity =
    u.down > 0 ? 'critical' : u.degraded > 0 || u.refused > 0 || u.engines_silent > 0 ? 'warning' : 'ok';
  const parts: string[] = [];
  if (u.down > 0) parts.push(m.llm_endpoint_count_down({ count: u.down }));
  if (u.degraded > 0) parts.push(m.llm_endpoint_count_degraded({ count: u.degraded }));
  if (u.refused > 0) parts.push(m.llm_endpoint_count_refused({ count: u.refused }));
  if (u.engines_silent > 0) parts.push(u.engines_silent === 1 ? m.llm_endpoint_count_silent_one() : m.llm_endpoint_count_silent_other({ count: u.engines_silent }));
  const subtitle =
    parts.length > 0
      ? parts.join(' · ')
      : u.servers_total === 1
        ? m.llm_endpoint_count_healthy_one()
        : m.llm_endpoint_count_healthy_other({ count: u.servers_total });
  const href = u.down_server_id ? `/dashboard/servers/${u.down_server_id}` : '/dashboard/servers';
  return { count: u.down + u.degraded, severity, subtitle, href };
}

/** The order after moving `id` one place (`delta` -1 = up, +1 = down), or
 *  null when it is already at that end or not in the list. */
export function moveEndpoint(ids: readonly string[], id: string, delta: -1 | 1): string[] | null {
  const from = ids.indexOf(id);
  const to = from + delta;
  if (from < 0 || to < 0 || to >= ids.length) return null;
  const next = [...ids];
  [next[from], next[to]] = [next[to], next[from]];
  return next;
}

export type CellGlyph = 'listed' | 'assumed' | 'not_served' | 'missing';

/** What a membership cell shows. An endpoint that answered "model not found"
 *  for the model since its last discovery answer is flagged whatever the
 *  membership claims — the claim is what that answer contradicts. */
export function cellGlyph(c: Pick<Cell, 'state' | 'model_missing_reports'>): CellGlyph {
  if ((c.model_missing_reports ?? 0) > 0) return 'missing';
  return c.state;
}

/** Why the discovery kept the models an endpoint did not list. */
export function keptReason(reason: string): string {
  switch (reason) {
    case 'first_answer':
      return m.llm_endpoint_kept_first_answer();
    case 'server_first_sync':
      return m.llm_endpoint_kept_first_sync();
    case 'short_answer':
      return m.llm_endpoint_kept_short_answer();
    default:
      return reason.replaceAll('_', ' ');
  }
}

/** The sentence a removal preview shows. */
export function removalSummary(r: Pick<Removal, 'retired_models' | 'routes_deleted' | 'routes_disabled'>, url: string): string {
  if (r.retired_models.length === 0) {
    return m.llm_endpoint_remove_nothing_retired({ url });
  }
  const names = r.retired_models.join(', ');
  const parts = [m.llm_endpoint_remove_retires({ url, names })];
  if (r.routes_disabled > 0) {
    parts.push(r.routes_disabled === 1 ? m.llm_endpoint_remove_routes_disabled_one() : m.llm_endpoint_remove_routes_disabled_other({ count: r.routes_disabled }));
  }
  if (r.routes_deleted > 0) {
    parts.push(r.routes_deleted === 1 ? m.llm_endpoint_remove_routes_deleted_one() : m.llm_endpoint_remove_routes_deleted_other({ count: r.routes_deleted }));
  }
  return `${parts.join('. ')}.`;
}
