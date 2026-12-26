<script lang="ts">
  // A session in a list: a conversation, a sub-agent under its parent, or the
  // calls of a client that used tools and no model.
  import { portalWorkspace, sessionHref } from '#lib/selfScoped.js';
  import { formatTokens, parseAlertLines } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
  import { linkChipLabel } from '#lib/colormaps/linkage.js';
  import type { SessionSummary } from '#lib/api-types.js';
  import type { BadgeCode } from '#lib/badges.js';
  import { sessionTitle, type Around } from '#lib/browse/sessionTree.js';
  import { page } from '$app/state';
  import AlertTag from '#lib/components/browse/AlertTag.svelte';
  import SandboxTag from '#lib/components/browse/SandboxTag.svelte';
  import SessionBadges from '#lib/components/browse/SessionBadges.svelte';
  import SessionLine from '#lib/components/browse/SessionLine.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';

  interface Props {
    session: SessionSummary;
    appName?: (id: string | null) => string;
    /** Member self-view: the row is always the caller's own, so the redundant
     *  user identity is hidden. Default (admin) shows it. */
    selfScoped?: boolean;
    /** What the row above already says, for a row shown under it: said once. */
    around?: Around;
    /** Where its run's requests are listed. */
    runRequests?: string;
    /** The activity explorer around it (`SessionLine`). */
    explore?: string | null;
    /** Its sub-agents, shown under the row (a tree only). */
    expand?: { open: boolean; toggle: () => void };
    onbadge?: (code: BadgeCode) => void;
    /** The badge codes the list is filtered on. */
    filtered?: readonly string[];
  }

  let { session, appName = (id: string | null) => id || '', selfScoped = false, around, runRequests, explore, expand, onbadge, filtered }: Props = $props();

  // The plane comes from the pathname; on the portal the workspace whose
  // activity is being viewed rides along (`setPortalWorkspace` on the page): a
  // row may be a teammate's, and its detail narrows to the caller without it.
  const viewedWorkspace = portalWorkspace();
  const hrefOf = (id: string) => sessionHref(page.params.slug ?? '', page.url.pathname, id, viewedWorkspace());

  const app = $derived(session.app_id ? appName(session.app_id) : '');
  const nestedAgent = $derived(around?.kind === 'session');
  const toolsOnly = $derived(session.turn_count === 0);
  const alertLines = $derived(parseAlertLines(session.alert_note, session.alert_level));
  const subAgents = $derived(session.links?.sub_agents ?? 0);
  const parent = $derived(session.link && !(nestedAgent && session.link.kind === 'sub_agent') ? session.link : undefined);
  const cached = $derived((session.total_cache_creation_tokens || 0) + (session.total_cache_read_tokens || 0));
  // A figure of zero because no price is known is not a cost of zero.
  const unpriced = $derived(session.spend?.amount === 0 && (session.badge_codes ?? []).includes('unpriced'));
</script>

<div data-testid="session-row" data-session={session.session_id}>
  <SessionLine
    icon={nestedAgent ? 'subAgent' : toolsOnly ? 'bag' : session.run && !around ? 'sandbox' : 'chat'}
    tone={session.run && !around ? 'success' : 'neutral'}
    title={sessionTitle(session, app)}
    href={hrefOf(session.session_id)}
    expand={expand ? { ...expand, label: expand.open ? m.session_hide_sub_agents() : m.session_show_sub_agents() } : undefined}
    alert={alertLines[0]}
    turns={session.turn_count}
    tokens={session.total_tokens ?? 0}
    tokensTitle={cached > 0 ? `${formatTokens(cached)} ${m.session_row_cached()}` : undefined}
    spend={unpriced ? undefined : (session.spend ?? null)}
    at={session.last_timestamp}
    {explore}
  >
    {#snippet meta()}
      {#if nestedAgent}<span>{m.session_sub_agent()}</span>{/if}
      {#if !selfScoped && !around}
        <span class="truncate">{session.user_email || session.user_id?.slice(0, 8) || m.session_row_unknown()}</span>
      {/if}
      {#if app && !toolsOnly && !around?.apps.includes(session.app_id ?? '')}<span class="truncate" title={session.app_id}>{app}</span>{/if}
      {#if session.workspace_name && !around?.workspaces.includes(session.workspace_name)}<span class="truncate">{session.workspace_name}</span>{/if}
      {#if session.model_used || session.model_requested}<span class="truncate">{session.model_used || session.model_requested}</span>{/if}
      {#if session.run && !around}<SandboxTag run={session.run} href={runRequests} />{/if}
      {#if session.alert_level}
        <AlertTag level={session.alert_level} axis={alertLines[0]?.axis} title={alertLines.map((l) => `${l.axis}: ${l.text}`).join('\n')} />
      {/if}
      {#if subAgents > 0}<TagBadge>{subAgents} {subAgents === 1 ? m.session_row_child() : m.session_row_children()}</TagBadge>{/if}
      {#if session.links?.sub_agent_alert}<AlertTag level={session.links.sub_agent_alert} subAgent />{/if}
      <SessionBadges codes={session.badge_codes ?? []} {onbadge} {filtered} />
      {#if session.links?.continued_in}{@render link(session.links.continued_in, `${m.session_row_continued_in()} →`)}{/if}
      {#if parent}{@render link(parent.session_id, `→ ${linkChipLabel(parent.kind)}`)}{/if}
    {/snippet}
  </SessionLine>
</div>

{#snippet link(id: string, text: string)}
  <a href={hrefOf(id)} class="relative z-10 rounded-sm bg-(--accent)/10 px-1.5 py-0.5 text-[10px] text-(--accent) hover:underline">{text}</a>
{/snippet}
