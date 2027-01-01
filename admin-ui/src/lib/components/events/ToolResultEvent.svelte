<script lang="ts">
  import { parseJsonObj, formatArgValue } from './tool-helpers';
  import { m } from '#lib/paraglide/messages.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { guardrailsTone, type GuardrailInfo } from '#lib/badges.js';
  import GuardrailBanner from './GuardrailBanner.svelte';
  import GuardrailPill from './GuardrailPill.svelte';

  type RedactionInfo = {
    tool_use_id: string;
    tool_name?: string | null;
    original_content: string;
    redacted_content: string;
    not_applied?: boolean;
    rule_name: string;
    reason: string;
    rule_id: string;
  };

  type ToolResultEvent = {
    type: 'tool_result';
    tool_call_id: string;
    content: string;
    is_new?: boolean;
    turn?: number;
    redacted?: RedactionInfo | null;
    guardrails?: GuardrailInfo[];
  };

  interface Props {
    event: ToolResultEvent;
    showPrior?: boolean;
    defaultExpanded?: boolean;
  }

  let { event, showPrior = true, defaultExpanded = false }: Props = $props();

  // Snapshot `defaultExpanded` at mount time only. Making this a reactive
  // `$effect` would reset the user's manual expand/collapse every time the
  // parent list re-renders — surprising and unwanted.
  // svelte-ignore state_referenced_locally
  let expanded = $state(defaultExpanded);
  let showOriginal = $state(false);
  let resultObj = $derived(parseJsonObj(event.content));
  let isRedacted = $derived(!!event.redacted);
  let guardrails = $derived(event.guardrails ?? []);
  let borderColor = $derived(
    guardrails.length > 0
      ? `var(--${guardrailsTone(guardrails)})`
      : isRedacted
        ? 'var(--warning)'
        : 'var(--tag-cyan-bg)',
  );
  let headerColor = $derived(isRedacted ? 'var(--warning)' : 'var(--tag-cyan-text)');
</script>

{#if !(event.is_new === false && !showPrior)}
  <div class="flex justify-start {event.is_new === false ? 'opacity-40' : ''}">
    <div
      class="max-w-[85%] rounded-xl bg-(--bg-primary) border overflow-hidden"
      data-tool-result={event.is_new === false ? undefined : event.tool_call_id}
      tabindex="-1"
      style="border-color: {borderColor}"
    >
      <button
        type="button"
        onclick={() => (expanded = !expanded)}
        aria-expanded={expanded}
        class="w-full flex items-center gap-2 px-4 py-2.5 text-left hover:bg-(--bg-elevated) transition-colors"
      >
        <span
          class="inline-block text-xs transition-transform {expanded ? 'rotate-90' : ''}"
          style="color: {headerColor}"
        >&#9654;</span>
        <span style="color: {headerColor}">&#8626;</span>
        <span class="text-xs font-semibold" style="color: {headerColor}">{m.event_result()}</span>
        {#if isRedacted}
          <StatusChip tone="warning" icon="errorCircle" label={event.redacted?.not_applied ? m.conv_not_applied() : m.event_redacted()} />
        {/if}
        <GuardrailPill {guardrails} />
        {#if event.tool_call_id}
          <span class="text-xs font-mono text-(--text-secondary)">{event.tool_call_id}</span>
        {/if}
        <span class="text-xs text-(--text-secondary)">{m.event_n_chars({ count: (event.content ?? '').length })}</span>
        {#if event.is_new === false}
          <TagBadge>{m.event_prior()}</TagBadge>
        {/if}
      </button>
      {#if expanded}
        <div class="px-4 pb-3 max-h-64 overflow-y-auto">
          {#if isRedacted && showOriginal && event.redacted}
            <!-- The other side of the rewrite: what the model was sent before it, or
                 — an observing policy's rewrite, which left the result as sent —
                 what it would have been sent. -->
            <pre class="text-xs font-mono text-(--error) whitespace-pre-wrap">{event.redacted.not_applied ? event.redacted.redacted_content : event.redacted.original_content}</pre>
          {:else if resultObj}
            <table class="w-full">
              <tbody>
                {#each Object.entries(resultObj) as [key, val]}
                  <tr>
                    <td class="pr-3 py-0.5 text-[11px] font-mono text-(--text-secondary) whitespace-nowrap align-top">{key}</td>
                    <td class="py-0.5 text-[11px] font-mono text-(--text-primary) break-all">{formatArgValue(val)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}
            <pre class="text-xs font-mono text-(--text-secondary) whitespace-pre-wrap">{event.content}</pre>
          {/if}
        </div>
      {/if}
      {#if event.redacted}
        <FormError severity="warning" class="mx-4 my-2">
          <TagBadge class="font-mono">{event.redacted.rule_id}</TagBadge>
          <span class="font-semibold">{event.redacted.rule_name || m.event_redacted_by_policy()}</span>
          {event.redacted.not_applied ? m.event_result_rewrite_not_applied() : m.event_result_rewritten()}
          <button
            type="button"
            onclick={() => { showOriginal = !showOriginal; expanded = true; }}
            class="ml-1 underline hover:no-underline"
            title={m.event_toggle_redacted_original()}
          >{showOriginal === !event.redacted.not_applied ? m.event_show_redacted() : m.event_show_original()}</button>
          {#if event.redacted.reason}<span class="mt-0.5 block">{event.redacted.reason}</span>{/if}
        </FormError>
      {/if}
      {#each guardrails as guardrail}
        <GuardrailBanner {guardrail} />
      {/each}
    </div>
  </div>
{/if}
