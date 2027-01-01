<script lang="ts">
  import { parseArgs, formatArgValue, formatArgs } from './tool-helpers';
  import { scoreText, whatText, type Finding } from '#lib/findings.js';
  import SignalBadge from '#lib/components/findings/SignalBadge.svelte';
  import { m as msg } from '#lib/paraglide/messages.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RuleLink from '#lib/components/events/RuleLink.svelte';
  import RiskChip from '#lib/components/events/RiskChip.svelte';

  type ToolCallBlock = {
    rule_id?: string | null;
    rule_title?: string | null;
    reason: string;
    phase: string;
    not_applied?: boolean;
  };

  type ToolArgModification = {
    field: string;
    original: unknown;
    effective: unknown;
    rule_id: string;
    not_applied?: boolean;
  };

  type InterceptionInfo = {
    rule_id: string;
    rule_title?: string | null;
    replaced_name: string;
    server_type?: string | null;
  };

  type ToolCallEvent = {
    type: 'tool_call';
    name: string;
    id: string;
    arguments: unknown;
    risk_level?: string | null;
    risk_description?: string | null;
    is_new?: boolean;
    turn?: number;
    blocked?: ToolCallBlock | null;
    intercepted?: InterceptionInfo | null;
    modifications?: ToolArgModification[] | null;
  };

  interface Props {
    event: ToolCallEvent;
    showPrior?: boolean;
    /** What was found in this call. */
    findings?: readonly Finding[];
  }

  let { event, showPrior = true, findings = [] }: Props = $props();

  let argsObj = $derived(parseArgs(event.arguments));
  let isDanger = $derived(event.risk_level === 'danger');
  // A call policy would have blocked and that ran is shown apart from one it
  // stopped: an amber card, never the red one.
  let notApplied = $derived(!!event.blocked?.not_applied);
  let isBlocked = $derived(!!event.blocked && !notApplied);
  let isIntercepted = $derived(!!event.intercepted);
  let modsByField = $derived.by(() => {
    const out = new Map<string, ToolArgModification>();
    for (const m of event.modifications ?? []) {
      out.set(m.field, m);
    }
    return out;
  });
  // A blocked call always overrides the border color to red; the banner
  // below makes the reason explicit.
  let borderColor = $derived(
    notApplied
      ? 'var(--warning)'
      : isBlocked
      ? 'var(--error)'
      : isDanger
        ? 'var(--error)'
        : isIntercepted
          ? 'var(--accent)'
          : 'var(--tag-orange-bg)',
  );
  let headerColor = $derived(
    notApplied
      ? 'var(--warning)'
      : isBlocked || isDanger
      ? 'var(--error)'
      : isIntercepted
        ? 'var(--accent)'
        : 'var(--tag-orange-text)',
  );
</script>

{#if !(event.is_new === false && !showPrior)}
  <div class="flex justify-end {event.is_new === false ? 'opacity-40' : ''}">
    <div
      class="max-w-[85%] rounded-xl bg-(--bg-primary) border overflow-hidden scroll-mt-20"
      data-tool-call={event.is_new === false ? undefined : event.id}
      tabindex="-1"
      style="border-color: {borderColor}"
    >
      <div class="flex items-center gap-2 px-4 py-2.5 border-b border-(--border)">
        <span style="color: {headerColor}">&#9881;</span>
        <span class="text-xs font-semibold" style="color: {headerColor}">{event.name}</span>
        {#if isBlocked}
          <StatusChip tone="error" icon="blocked" label={msg.event_blocked()} />
        {:else if !notApplied && event.risk_level && event.risk_level !== 'safe'}
          <RiskChip risk={event.risk_level} title={event.risk_description || undefined} />
        {/if}
        {#if event.id}
          <span class="text-xs font-mono text-(--text-secondary)">{event.id}</span>
        {/if}
        {#if event.is_new === false}
          <TagBadge>{msg.event_prior()}</TagBadge>
        {/if}
      </div>
      <div class="px-4 py-2.5">
        {#if argsObj}
          <table class="w-full">
            <tbody>
              {#each Object.entries(argsObj) as [key, val]}
                {const mod = $derived(modsByField.get(key))}
                <tr>
                  <td class="pr-3 py-0.5 text-[11px] font-mono text-(--text-secondary) whitespace-nowrap align-top">{key}</td>
                  <td class="py-0.5 text-[11px] font-mono text-(--text-primary) break-all">
                    {#if mod?.not_applied}
                      <!-- An observing policy's rewrite: the call kept its value. -->
                      <span>{formatArgValue(mod.original)}</span>
                      <span class="mx-1 text-(--text-secondary)">⇢</span>
                      <span class="text-(--text-secondary)">{formatArgValue(mod.effective)}</span>
                      <TagBadge class="ml-1 font-mono">{mod.rule_id}</TagBadge>
                      <TagBadge color="amber" class="ml-1">{msg.conv_not_applied()}</TagBadge>
                    {:else if mod}
                      <span class="line-through text-(--text-secondary)">{formatArgValue(mod.original)}</span>
                      <span class="mx-1 text-(--text-secondary)">→</span>
                      <span>{formatArgValue(mod.effective)}</span>
                      <TagBadge class="ml-1 font-mono">{mod.rule_id}</TagBadge>
                    {:else}
                      {formatArgValue(val)}
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        {:else}
          <pre class="text-xs font-mono text-(--text-secondary) whitespace-pre-wrap">{formatArgs(event.arguments)}</pre>
        {/if}
      </div>
      <!-- A tool rule's is the line below, with its rule. -->
      {#each findings.filter((f) => f.by !== 'tool_policy') as f, at (at)}
        <p class="flex items-center gap-2 border-t border-(--border) px-4 py-2 text-xs text-(--text-primary)" data-testid="call-finding">
          <SignalBadge signal={f} />
          <span class="wrap-anywhere">{whatText(f)}</span>
          <span class="text-(--text-secondary)">{scoreText(f)}</span>
        </p>
      {/each}
      {#if event.blocked}
        {const phase = $derived(event.blocked.phase === 'response' ? msg.event_response() : msg.event_request())}
        <FormError severity={notApplied ? 'warning' : 'error'} class="mx-4 mb-2.5">
          {#if event.blocked.rule_id}<RuleLink id={event.blocked.rule_id} />{/if}
          {#if event.blocked.rule_title}
            <span class="font-semibold">{event.blocked.rule_title}</span>
            {notApplied ? msg.event_would_block_suffix() : msg.event_blocked_by_policy_suffix()}
          {:else}
            <span class="font-semibold">{notApplied ? msg.event_would_block() : msg.event_blocked_by_policy()}</span>
          {/if}
          <span class="opacity-80">({phase})</span>
          {#if event.blocked.reason}<span class="mt-0.5 block">{event.blocked.reason}</span>{/if}
        </FormError>
      {/if}
      {#if event.intercepted}
        <FormError severity="info" class="mx-4 mb-2.5">
          <RuleLink id={event.intercepted.rule_id} />
          {#if event.intercepted.rule_title}
            <span class="font-semibold">{event.intercepted.rule_title}</span>
            {msg.event_intercepted_by_policy_suffix()}
          {:else}
            <span class="font-semibold">{msg.event_intercepted_by_policy()}</span>
            {msg.event_run_server_side()}
          {/if}
          <span class="opacity-80">({msg.event_request()})</span>
        </FormError>
      {/if}
    </div>
  </div>
{/if}
