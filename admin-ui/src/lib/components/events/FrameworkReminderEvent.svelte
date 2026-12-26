<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { guardrailsTone, type GuardrailInfo } from '#lib/badges.js';
  import GuardrailBanner from '#lib/components/events/GuardrailBanner.svelte';
  import GuardrailPill from '#lib/components/events/GuardrailPill.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Label = components['schemas']['VolatileLabel'];

  /** The name of each volatile-block family the backend labels a reminder with. */
  const LABELS: Record<Label, () => string> = {
    deferred_tools: () => m.conv_meta_deferred_tools(),
    system_reminder: () => m.conv_meta_system_reminder(),
    session_context: () => m.conv_meta_session_context(),
    local_command: () => m.conv_meta_local_command(),
    command: () => m.conv_meta_command(),
    environment: () => m.conv_meta_environment(),
    project_instructions: () => m.conv_meta_project_instructions(),
    memory: () => m.conv_meta_memory(),
    compaction_request: () => m.conv_meta_compaction_request(),
    compaction_summary: () => m.conv_compaction_summary(),
  };

  let { label, content, guardrails = [], prior = false }: {
    label: Label;
    content: string;
    /** What the gateway found in it: shown with the card closed too. */
    guardrails?: GuardrailInfo[];
    /** From an earlier turn: the session view passes it from `is_new`; the
     *  request detail shows one request, so passes nothing. */
    prior?: boolean;
  } = $props();
  let expanded = $state(false);
</script>

<!-- A volatile block (<system-reminder>, etc.) the backend split out of a
     message's text, or a message the client wrote: collapsed, its raw bytes on expand. -->
<div
  class="rounded-xl border border-dashed border-(--text-secondary) bg-(--bg-secondary)/30 overflow-hidden {prior ? 'opacity-40' : ''}"
  style={guardrails.length > 0 ? `border-color: var(--${guardrailsTone(guardrails)})` : ''}
  data-testid="client-text"
>
  <button
    onclick={() => (expanded = !expanded)}
    aria-expanded={expanded}
    class="w-full flex items-center gap-2 px-4 py-2 text-left hover:bg-(--bg-elevated) transition-colors"
  >
    <span class="inline-block text-[10px] transition-transform {expanded ? 'rotate-90' : ''} text-(--text-secondary)">&#9654;</span>
    <span class="text-[10px] font-semibold uppercase tracking-wider text-(--text-secondary)">{LABELS[label]()}</span>
    <span class="text-[10px] text-(--text-secondary)">{m.conv_n_chars({ count: content.length })}</span>
    {#if prior}
      <span class="text-[9px] px-1.5 py-0.5 rounded-sm bg-(--bg-secondary) text-(--text-secondary) font-medium">{m.conv_prior()}</span>
    {/if}
    {#each guardrails as g}<GuardrailPill guardrail={g} />{/each}
  </button>
  {#if expanded}
    <div class="px-4 pb-3 text-sm text-(--text-primary)">
      <pre class="whitespace-pre-wrap font-mono text-xs">{content}</pre>
    </div>
  {/if}
  {#each guardrails as g}<GuardrailBanner guardrail={g} text={content} />{/each}
</div>
