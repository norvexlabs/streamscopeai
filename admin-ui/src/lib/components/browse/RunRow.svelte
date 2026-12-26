<script lang="ts">
  // One `ssai run` that holds several sessions, as one row: what they add up
  // to. A click opens them under it.
  import type { RunGroup, SessionRun, SessionSummary } from '#lib/api-types.js';
  import type { BadgeCode } from '#lib/badges.js';
  import { runTitle } from '#lib/browse/sessionTree.js';
  import { m } from '#lib/paraglide/messages.js';
  import AlertTag from '#lib/components/browse/AlertTag.svelte';
  import SandboxTag from '#lib/components/browse/SandboxTag.svelte';
  import SessionBadges from '#lib/components/browse/SessionBadges.svelte';
  import SessionLine from '#lib/components/browse/SessionLine.svelte';

  interface Props {
    /** The session the run is listed at: its newest. */
    session: SessionSummary;
    run: SessionRun;
    group: RunGroup;
    appName: (id: string | null) => string;
    selfScoped?: boolean;
    expand: { open: boolean; toggle: () => void };
    onbadge?: (code: BadgeCode) => void;
    filtered?: readonly string[];
    /** Keep the place of the explorer's link, which each session of the run has. */
    explorePlace?: boolean;
  }

  let { session, run, group, appName, selfScoped = false, expand, onbadge, filtered, explorePlace = false }: Props = $props();
</script>

<div data-testid="run-row" data-run={run.run_id}>
  <SessionLine
    icon={group.conversation_count > 0 ? 'sandbox' : 'bag'}
    tone="success"
    title={runTitle(group, appName)}
    expand={{ ...expand, label: expand.open ? m.session_run_hide() : m.session_run_show() }}
    turns={group.turn_count}
    tokens={group.total_tokens}
    spend={group.spend?.amount === 0 && group.badge_codes.includes('unpriced') ? undefined : (group.spend ?? null)}
    at={group.last_timestamp}
    explore={explorePlace ? null : undefined}
  >
    {#snippet meta()}
      {#if !selfScoped}<span class="truncate">{session.user_email || session.user_id?.slice(0, 8) || m.session_row_unknown()}</span>{/if}
      {#if group.workspace_names.length}<span class="truncate">{group.workspace_names.join(', ')}</span>{/if}
      <SandboxTag {run} />
      {#if group.alert_level}<AlertTag level={group.alert_level} />{/if}
      <SessionBadges codes={group.badge_codes} {onbadge} {filtered} />
    {/snippet}
  </SessionLine>
</div>
