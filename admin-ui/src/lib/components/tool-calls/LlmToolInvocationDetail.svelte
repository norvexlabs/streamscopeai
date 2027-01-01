<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Per-invocation expansion body for LLM rows in the /tool-calls feed.
  // The audit page renders a per-turn `<LlmAuditDetail>` (the whole LLM
  // exchange); this is the narrower per-call view — one ToolCall paired
  // with one ToolResult, plus jump links and the redaction banner.

  import type { ToolInvocation } from '#lib/api-types.js';
  import ToolCallEvent from '#lib/components/events/ToolCallEvent.svelte';
  import ToolResultEvent from '#lib/components/events/ToolResultEvent.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { requestHref } from '#lib/deeplinks.js';

  let slug = $derived(page.params.slug ?? '');

  interface Props {
    item: ToolInvocation;
  }

  let { item }: Props = $props();
</script>

<div class="space-y-3">
  <!-- Jump links -->
  <div class="flex items-center gap-3 text-xs">
    <a
      href={thref(slug, `/sessions/${item.session_id}`)}
      class="text-(--accent) hover:underline inline-flex items-center gap-1"
    >
      <Icon name="externalLink" size="sm" color="var(--accent)" />
      {m.tool_call_to_session()}
    </a>
    <a
      href={thref(slug, requestHref(item.call_request_id))}
      class="text-(--accent) hover:underline inline-flex items-center gap-1"
    >
      <Icon name="externalLink" size="sm" color="var(--accent)" />
      {m.tool_call_to_audit()}
    </a>
  </div>

  <!-- Redaction diff -->
  {#if item.redaction}
    <FormError severity="warning">
      <span class="font-semibold">{m.tool_call_redacted_by({ rule: item.redaction.rule_name })}</span>
      <span class="block">{item.redaction.reason}</span>
      <span class="mt-1 block font-mono text-(--text-primary)"><span class="text-(--text-secondary)">{m.tool_call_was()}</span> {item.redaction.original_content.slice(0, 240)}{item.redaction.original_content.length > 240 ? '…' : ''}</span>
      <span class="block font-mono text-(--text-primary)"><span class="text-(--text-secondary)">{m.tool_call_now()}</span> {item.redaction.redacted_content.slice(0, 240)}{item.redaction.redacted_content.length > 240 ? '…' : ''}</span>
    </FormError>
  {/if}

  <!-- Canonical call event — the backend always sets this to a `tool_call`
       variant of ConversationEvent. The rule-identity banner for blocked
       calls is rendered inside the component from `call_event.blocked`. -->
  {#if item.call_event.type === 'tool_call'}
    <ToolCallEvent event={item.call_event} />
  {/if}

  <!-- Canonical result event (paired) — absent when the call was blocked,
       since no result exists. The rule banner inside `ToolCallEvent` already
       explains the absence, so no fallback is needed here. -->
  {#if item.result_event && item.result_event.type === 'tool_result'}
    <ToolResultEvent event={item.result_event} defaultExpanded={true} />
  {/if}
</div>
