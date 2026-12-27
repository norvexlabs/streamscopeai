<script lang="ts">
  import Icon from '#lib/components/Icon.svelte';
  import { causeText } from '#lib/expertResults.js';
  import { m } from '#lib/paraglide/messages.js';
  import { getLocale } from '#lib/paraglide/runtime.js';
  import { isSelfScoped } from '#lib/selfScoped.js';
  import {
    foundTexts,
    severityBucket,
    guardrailIcon,
    guardrailTone,
    isToolDescription,
    GUARDRAIL_CATEGORY_LABELS,
    type GuardrailInfo,
  } from '#lib/badges.js';

  interface Props {
    guardrail: GuardrailInfo;
    /** The finding is on a call to an MCP server: in the request phase, it is
     *  about the call's arguments. */
    onToolCall?: boolean;
    /** The text the event shows: what was found is quoted from it. */
    text?: string;
  }

  let { guardrail, onToolCall = false, text = '' }: Props = $props();

  // Why a check failed is the administrator's to repair.
  const selfScoped = isSelfScoped();
  const QUOTED = 5;
  const found = $derived(foundTexts(guardrail, text));

  // Localize the Low/Med/High confidence bucket (severityBucket returns the raw
  // English bucket). Called per-render from markup, so the active locale applies.
  function confidenceLabel(confidence: number): string {
    switch (severityBucket(confidence)) {
      case 'High': return m.event_level_high();
      case 'Medium': return m.event_level_medium();
      default: return m.event_level_low();
    }
  }

  let tone = $derived(guardrailTone(guardrail));
  // The inbound surface (request phase) screens the user's own message / a
  // folded tool-result; the web surface (response phase) screens fetched
  // content. Same shield, different subject — the copy adapts so the operator
  // reads a true sentence either way.
  let inbound = $derived(guardrail.phase === 'request');
  // PII findings (`guardrail:pii`) read differently from the injection
  // classifier: the subject for a response-phase PII finding is the model's
  // reply, not fetched web content, and the entity types replace the
  // category/confidence detail.
  let pii = $derived(guardrail.name === 'guardrail:pii');
  let described = $derived(isToolDescription(guardrail));
  let inArguments = $derived(onToolCall && inbound && !described);
  let subject = $derived(
    described
      ? m.event_subject_tool_description()
      : inArguments
      ? m.event_subject_tool_arguments()
      : inbound
      ? m.event_subject_this_message()
      : pii
        ? m.event_subject_the_response()
        : m.event_subject_fetched_content(),
  );
  let entityList = $derived((guardrail.entities ?? []).join(', '));
  let headline = $derived.by(() => {
    if (guardrail.outcome === 'error') return m.event_guardrail_could_not_scan({ subject });
    if (pii) {
      // Arguments are never masked: the call is refused.
      if (guardrail.outcome === 'blocked' && inArguments) return m.event_pii_tool_call_refused();
      if (guardrail.outcome === 'blocked')
        return inbound
          ? m.event_pii_redacted_before_model()
          : m.event_pii_redacted_before_delivery();
      return m.event_pii_detected_in({ subject });
    }
    if (guardrail.outcome === 'blocked' && guardrail.error)
      return guardrail.expert ? m.event_content_withheld_unread() : m.event_content_withheld_injection();
    if (guardrail.category === 'policy') {
      if (guardrail.outcome !== 'blocked') return m.event_policy_detected_in({ subject });
      if (described) return m.event_policy_blocked_description();
      return inbound ? m.event_policy_blocked_message() : m.event_policy_blocked_content();
    }
    const jailbreak = guardrail.category === 'jailbreak';
    if (guardrail.outcome === 'blocked') {
      if (described)
        return jailbreak
          ? m.event_jailbreak_blocked_description()
          : m.event_injection_blocked_description();
      if (jailbreak)
        return inbound
          ? m.event_jailbreak_blocked_message()
          : m.event_jailbreak_blocked_content();
      return inbound
        ? m.event_injection_blocked_message()
        : m.event_injection_blocked_content();
    }
    return jailbreak
      ? m.event_jailbreak_detected_in({ subject })
      : m.event_injection_detected_in({ subject });
  });
</script>

<div
  class="flex items-start gap-2 px-4 py-2 border-t"
  style="border-color: var(--{tone}-border); background: var(--{tone}-bg)"
>
  <Icon name={guardrailIcon(guardrail)} size="sm" {tone} />
  <div class="flex-1 text-[11px] leading-snug" style="color: var(--{tone})">
    <span class="font-semibold">{headline}</span>
    {#if pii}
      {#if entityList}
        <span class="opacity-80">— {entityList}</span>
      {/if}
      {#if found.length > 0}
        <div class="text-[10px] mt-0.5 break-all font-mono" data-testid="guardrail-found">
          {found.slice(0, QUOTED).join(' · ')}{#if found.length > QUOTED}{' '}+{found.length - QUOTED}{/if}
        </div>
      {/if}
    {:else if guardrail.outcome !== 'error' && !guardrail.error && guardrail.category != null && guardrail.confidence != null}
      <span class="opacity-80">
        — {GUARDRAIL_CATEGORY_LABELS[guardrail.category] ?? guardrail.category},
        {m.event_confidence({ level: confidenceLabel(guardrail.confidence) })}
      </span>
      {#if guardrail.repeat}
        <span class="opacity-80">({m.event_already_reported_on_call()})</span>
      {/if}
    {/if}
    {#if guardrail.expert}
      <span class="opacity-80">— {guardrail.expert}</span>
    {/if}
    {#if guardrail.detector}
      <span class="opacity-80">({guardrail.detector})</span>
    {/if}
    {#if guardrail.target}
      <div class="text-[10px] opacity-70 mt-0.5 break-all font-mono">{guardrail.target}</div>
    {/if}
    {#if guardrail.error}
      <div class="text-[10px] opacity-70 mt-0.5 wrap-break-word">
        {guardrail.outcome === 'error' ? m.event_failed_open() : m.event_failed_closed()}
        {#if !selfScoped}{m.event_check_why({ cause: causeText(guardrail.error, getLocale()) })}{/if}
      </div>
    {/if}
  </div>
</div>
