<script lang="ts">
  import type { components } from '#lib/generated/api-types.js';
  import { formatArgValue, parseJsonObj } from './tool-helpers';
  import type { GuardrailInfo } from '#lib/badges.js';
  import GuardrailBanner from '#lib/components/events/GuardrailBanner.svelte';
  import { m as msg } from '#lib/paraglide/messages.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RuleLink from '#lib/components/events/RuleLink.svelte';
  import { callFailed, programSource, resultParts, type ProgramCall } from '#lib/programCalls.js';
  import Self from './McpCallEvent.svelte';

  type McpTransformDiff = components['schemas']['McpTransformDiff'];

  type McpCallEvent = {
    type: 'mcp_call';
    request_id: string;
    timestamp: string;
    method: string;
    tool_id?: string | null;
    prompt_id?: string | null;
    resource_uri?: string | null;
    virtual_server_slug?: string | null;
    upstream_server_name?: string | null;
    status_code?: number | null;
    error_code?: number | null;
    error_message?: string | null;
    latency_ms?: number | null;
    transform_diff?: McpTransformDiff | null;
    params?: unknown;
    result?: unknown;
    guardrails?: GuardrailInfo[];
    turn?: number;
  };

  interface Props {
    event: McpCallEvent;
    /** The calls this one made, when it ran a program: shown inside it. */
    calls?: ProgramCall[];
    /** Shown inside the program that made it: takes the whole width. */
    nested?: boolean;
  }

  let { event, calls = [], nested = false }: Props = $props();

  // A program is one line until opened: what went wrong in its calls is said there.
  const source = $derived(programSource(event));
  const failedCalls = $derived(calls.filter(callFailed).length);
  const flaggedCalls = $derived(calls.filter((c) => (c.guardrails ?? []).length > 0).length);

  let isError = $derived(
    event.error_code != null || (event.status_code != null && event.status_code >= 400),
  );

  // Surface the policy rule id if a rule fired on this call. Mirrors the
  // chip the LLM tool-call event renders for `blocked.rule_id`.
  let ruleId = $derived(event.transform_diff?.policy_classification?.rule_id ?? null);

  // When this is an intercepted `sampling/createMessage`, render an inline
  // chip + a one-line summary so operators can see at a glance that the
  // gateway answered (not the agent). The matching `llm_audit` row lives
  // under the same `session_id` — operators can pivot via Session view.
  let samplingIntercept = $derived(event.transform_diff?.sampling_intercept ?? null);

  let target = $derived(event.tool_id || event.prompt_id || event.resource_uri || null);
  let formatLatency = $derived(
    event.latency_ms != null ? `${event.latency_ms} ms` : null,
  );
  let borderColor = $derived(isError ? 'var(--error-border)' : 'var(--tag-indigo-bg)');
  let headerColor = $derived(isError ? 'var(--error)' : 'var(--tag-indigo-text)');

  // Extract the user-facing arguments object — same shape as
  // ToolCallEvent.arguments for visual parity.
  let argsObj = $derived.by((): Record<string, unknown> | null => {
    const p = event.params;
    if (!p || typeof p !== 'object') return null;
    const params = p as Record<string, unknown>;
    if (event.method === 'tools/call'  && params.arguments && typeof params.arguments === 'object') {
      return params.arguments as Record<string, unknown>;
    }
    if (event.method === 'prompts/get' && params.arguments && typeof params.arguments === 'object') {
      return params.arguments as Record<string, unknown>;
    }
    if (event.method === 'resources/read' && typeof params.uri === 'string') {
      return { uri: params.uri };
    }
    return params;
  });

  const answer = $derived(resultParts(event.result));
  const resultText = $derived(answer.text || null);
  let resultObj = $derived(resultText ? parseJsonObj(resultText) : null);

  // Hide expansion for list-style methods (`initialize`, `tools/list`, …)
  // — the response is a noisy capability dump, the request is empty.
  let isListLike = $derived(
    ['initialize', 'tools/list', 'resources/list', 'prompts/list'].includes(event.method),
  );
  let hasArgs   = $derived(argsObj && Object.keys(argsObj).length > 0);
  let hasResult = $derived(resultText != null || event.result != null);
  let canExpand = $derived(!isListLike && (hasArgs || hasResult || calls.length > 0));

  let expanded = $state(false);
</script>

<!-- MCP gateway call — sits between LLM turns at its actual timestamp.
     Collapsed by default: a single inline badge with method, target,
     latency, and chips. Click to expand and see the JSON-RPC request
     params + response result inline. Centred because the call is
     neither user-side nor assistant-side — it's the proxy dispatching
     on the agent's behalf. -->
<div class="flex justify-center">
  <div
    class="{nested ? '' : 'max-w-[85%]'} rounded-xl bg-(--bg-primary) border overflow-hidden w-full"
    style="border-color: {borderColor}"
    data-testid={source != null ? 'program-call' : 'mcp-call'}
  >
    <!-- Collapsed badge row — clickable when there's something to show. -->
    <button
      type="button"
      class="w-full flex items-center gap-2 px-4 py-2 text-left {canExpand ? 'hover:bg-(--bg-elevated) cursor-pointer transition-colors' : 'cursor-default'}"
      onclick={() => { if (canExpand) expanded = !expanded; }}
      aria-expanded={canExpand ? expanded : undefined}
      disabled={!canExpand}
    >
      {#if canExpand}
        <span
          class="inline-block text-xs transition-transform {expanded ? 'rotate-90' : ''}"
          style="color: {headerColor}"
        >&#9654;</span>
      {:else}
        <span class="text-(--text-secondary) text-xs">·</span>
      {/if}
      <span style="color: {headerColor}">&#9874;</span>
      <span class="text-xs font-semibold" style="color: {headerColor}">MCP</span>
      <TagBadge class="font-mono">{event.method}</TagBadge>
      {#if target}
        <span class="font-mono text-xs text-(--text-primary) truncate" title={target}>{target}</span>
      {/if}
      {#if calls.length > 0}
        <span class="text-xs text-(--text-secondary) whitespace-nowrap" data-testid="program-call-count">
          {calls.length === 1 ? msg.event_program_calls_one() : msg.event_program_calls({ count: calls.length })}
        </span>
        {#if failedCalls > 0}
          <span class="text-xs font-semibold text-(--error) whitespace-nowrap">{msg.event_program_failed({ count: failedCalls })}</span>
        {/if}
        {#if flaggedCalls > 0}
          <span class="text-xs font-semibold text-(--warning) whitespace-nowrap" title={msg.event_program_flagged_title()}>{msg.event_program_flagged({ count: flaggedCalls })}</span>
        {/if}
      {/if}
      {#if ruleId}
        <RuleLink id={ruleId} />
      {/if}
      {#if samplingIntercept?.kind === 'served'}
        <StatusChip tone="info" icon="arrowsLR" label={msg.event_intercepted()} title={msg.event_sampling_served_tooltip({ model: samplingIntercept.model ?? msg.event_no_model(), latency: samplingIntercept.latency_ms })} />
      {:else if samplingIntercept?.kind === 'failed'}
        <StatusChip tone="error" icon="errorCircle" label={msg.event_intercept_failed()} title={msg.event_sampling_failed_tooltip({ reason: samplingIntercept.reason })} />
      {/if}
      {#if isError}
        <StatusChip tone="error" icon="errorCircle" label={event.error_code ? /* i18n-ok: the protocol */ `rpc ${event.error_code}` : `HTTP ${event.status_code}`} title={event.error_message || undefined} />
      {/if}
      <span class="ml-auto flex items-center gap-2 text-xs text-(--text-secondary)">
        {#if event.virtual_server_slug}
          <span class="font-mono">{event.virtual_server_slug}</span>
        {/if}
        {#if event.upstream_server_name}
          <span class="font-mono opacity-70">→ {event.upstream_server_name}</span>
        {/if}
        {#if formatLatency}
          <span class="font-mono">{formatLatency}</span>
        {/if}
      </span>
    </button>

    {#if !expanded}<FormError message={event.error_message} class="mx-4 my-2" />{/if}

    <!-- Expanded detail panel — request args (table) + response (text/JSON). -->
    {#if expanded}
      <div class="border-t border-(--border) divide-y divide-(--border)">
        {#if source != null}
          <div class="px-4 py-2.5">
            <p class="text-xs font-semibold text-(--text-secondary) mb-1">{msg.event_program()}</p>
            <pre class="text-xs font-mono text-(--text-primary) whitespace-pre-wrap max-h-96 overflow-y-auto" data-testid="program-source">{source}</pre>
          </div>
        {:else if hasArgs && argsObj}
          <div class="px-4 py-2.5">
            <p class="text-xs font-semibold text-(--text-secondary) mb-1">{msg.event_request()}</p>
            <table class="w-full">
              <tbody>
                {#each Object.entries(argsObj) as [key, val]}
                  <tr>
                    <td class="pr-3 py-0.5 text-[11px] font-mono text-(--text-secondary) whitespace-nowrap align-top">{key}</td>
                    <td class="py-0.5 text-[11px] font-mono text-(--text-primary) break-all">{formatArgValue(val)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
        {#if hasResult}
          <div class="px-4 py-2.5">
            <p class="text-xs font-semibold text-(--text-secondary) mb-1">{msg.event_response()}</p>
            {#if resultObj}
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
            {:else if resultText}
              <pre class="text-xs font-mono text-(--text-secondary) whitespace-pre-wrap max-h-64 overflow-y-auto">{resultText}</pre>
            {:else if answer.images.length === 0 && answer.others.length === 0 && event.result}
              <pre class="text-xs font-mono text-(--text-secondary) whitespace-pre-wrap max-h-64 overflow-y-auto">{JSON.stringify(event.result, null, 2)}</pre>
            {/if}
            {#each answer.images as src, i (i)}
              <img {src} alt={msg.event_result_image()} class="mt-2 max-h-64 max-w-full rounded-lg border border-(--border)" />
            {/each}
            {#each answer.others as part, i (i)}
              <pre class="mt-2 text-xs font-mono text-(--text-secondary) whitespace-pre-wrap max-h-64 overflow-y-auto">{JSON.stringify(part, null, 2)}</pre>
            {/each}
          </div>
        {/if}
        {#if event.error_message}
          <div class="px-4 py-2"><FormError message={event.error_message} /></div>
        {/if}
        {#if calls.length > 0}
          <div class="px-4 py-2.5" data-testid="program-calls">
            <p class="text-xs font-semibold text-(--text-secondary) mb-1.5">{msg.event_program_made()}</p>
            <div class="space-y-1.5">
              {#each calls as call (call.request_id)}
                <Self event={call} nested />
              {/each}
            </div>
          </div>
        {/if}
      </div>
    {/if}
  </div>

  {#each event.guardrails ?? [] as g, i (i)}
    <div class="border-t border-(--border)">
      <GuardrailBanner guardrail={g} onToolCall />
    </div>
  {/each}
</div>
