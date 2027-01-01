<script lang="ts">
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { isSelfScoped, portalWorkspace } from '#lib/selfScoped.js';
  import { fetchToolDefinition } from '#lib/toolDefinitions.js';
  import { m } from '#lib/paraglide/messages.js';
  import type { components } from '#lib/generated/api-types.js';

  // Discriminated-union extract: stays in sync with the generated
  // `ConversationEvent` whenever the variant evolves — the single source
  // of truth is the Rust enum, never the UI.
  type ToolsChangedEvent = Extract<
    components['schemas']['ConversationEvent'],
    { type: 'tools_changed' }
  >;
  /** One side's list: what was read, or that it could not be; `null` before a read, and where the turn had none. */
  type Side = { definition: unknown } | 'unread' | null;

  let { event }: { event: ToolsChangedEvent } = $props();

  // Capture the plane at init — `isSelfScoped()` reads Svelte context, which is
  // only legal during component initialization, never inside the async fetch
  // that the click handler kicks off (that would throw and wedge `loading`).
  const plane = { selfScoped: isSelfScoped(), workspaceId: portalWorkspace() };

  let expanded = $state(false);
  let loading = $state(false);
  let previous = $state.raw<Side>(null);
  let current = $state.raw<Side>(null);

  const missing = (hash: string | null | undefined, side: Side): hash is string => !!hash && (side === null || side === 'unread');

  /** Reads one side, unless it is held already. */
  async function sideOf(hash: string | null | undefined, held: Side): Promise<Side> {
    if (!missing(hash, held)) return held;
    try {
      const found = await fetchToolDefinition(plane, hash);
      return found ? { definition: found.definition ?? null } : 'unread';
    } catch {
      return 'unread';
    }
  }

  async function read() {
    if (loading) return;
    loading = true;
    [previous, current] = await Promise.all([sideOf(event.previous_hash, previous), sideOf(event.current_hash, current)]);
    loading = false;
  }

  function toggle() {
    expanded = !expanded;
    if (expanded && (missing(event.previous_hash, previous) || missing(event.current_hash, current))) void read();
  }

  const label = $derived(
    event.kind === 'policy_modified'
      ? m.event_tools_modified_by_policy()
      : m.event_tools_changed_between_turns(),
  );
</script>

{#snippet list(side: Side, hash: string | null | undefined)}
  {#if side === 'unread'}
    <ReadFailure title={m.event_failed_fetch_tool_def({ hash: hash?.slice(0, 8) ?? '' })} error={m.common_load_failed()} onretry={() => void read()} />
  {:else if side && side.definition != null}
    <pre class="text-[11px] font-mono whitespace-pre-wrap text-(--text-primary) max-h-64 overflow-auto">{JSON.stringify(side.definition, null, 2)}</pre>
  {:else}
    <p class="text-xs text-(--text-tertiary) italic">{m.event_no_tools()}</p>
  {/if}
{/snippet}

<div class="flex items-center gap-3 py-1">
  <div class="flex-1 border-t border-dashed border-(--accent)"></div>
  <button
    onclick={toggle}
    class="text-xs text-(--accent) font-medium flex items-center gap-1.5 px-3 py-1 rounded-full bg-(--accent)/10 border border-(--accent) hover:bg-(--accent)/15 transition-colors"
    aria-expanded={expanded}
  >
    <span class="inline-block text-xs transition-transform {expanded ? 'rotate-90' : ''}">&#9654;</span>
    {label}
  </button>
  <div class="flex-1 border-t border-dashed border-(--accent)"></div>
</div>

{#if expanded}
  <div class="rounded-lg border border-dashed border-(--accent) bg-(--accent)/5 overflow-hidden">
    {#if loading}
      <div class="px-3 py-2"><Skeleton variant="text" count={2} /></div>
    {:else}
      <div class="grid grid-cols-1 md:grid-cols-2 divide-x divide-(--border)">
        <div class="p-3">
          <p class="text-xs font-semibold text-(--text-secondary) mb-2">
            {event.kind === 'policy_modified' ? m.event_client_sent_available() : m.event_previous_turn()}
          </p>
          {@render list(previous, event.previous_hash)}
        </div>
        <div class="p-3">
          <p class="text-xs font-semibold text-(--text-secondary) mb-2">
            {event.kind === 'policy_modified' ? m.event_after_policy_effective() : m.event_this_turn()}
          </p>
          {@render list(current, event.current_hash)}
        </div>
      </div>
    {/if}
  </div>
{/if}
