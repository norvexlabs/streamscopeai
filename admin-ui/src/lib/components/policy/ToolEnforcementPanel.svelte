<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { auditHref } from '#lib/deeplinks.js';
  import { ask } from '#lib/ask.svelte.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import type { ToolEnforcementChoice } from '#lib/toolEnforcement.js';
  import type { components } from '#lib/generated/api-types.js';

  type Profile = components['schemas']['Profile'];

  interface Props {
    /** The tool-policy profile whose mode this edits. */
    profileId: string;
    /** Whether the profile currently observes — kept in step with what the
     *  server resolved, for the rule list's chips. */
    observing?: boolean;
  }

  let { profileId, observing = $bindable(false) }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  // One visit of a profile's id: an answer for a profile the page has since left is dropped.
  const shown = new KeyedContent<Profile>();
  const profile = $derived(shown.value ?? null);
  const counts = $derived(profile?.acting_rules ?? { block: 0, ask: 0, rewrite: 0 });
  let failure = $state('');

  // A Layered profile may follow the Default; the Default and a Standalone
  // profile always run in their own mode.
  const canFollow = $derived(!!profile?.inherits_from);
  const defaultMode = $derived(profile?.default_tool_enforcement ?? 'observe');
  const effective = $derived(profile?.effective_tool_enforcement ?? 'observe');
  // No value of its own: a Layered profile follows the Default; the Default or
  // a Standalone runs in the mode that reads as (Observe).
  const choice = $derived<ToolEnforcementChoice>(profile?.tool_enforcement ?? (canFollow ? 'follow' : effective));

  $effect(() => {
    observing = effective === 'observe';
  });

  async function load() {
    const visit = shown.show(profileId);
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}', { params: { path: { id: profileId } } });
    if (!shown.isCurrent(visit)) return;
    failure = error ? extractError(error) : '';
    shown.land(visit, data ?? null);
  }

  $effect(() => {
    if (profileId) void load();
  });

  /** Stores the mode; answers whether it was stored. */
  async function pick(next: ToolEnforcementChoice): Promise<boolean> {
    if (next === choice) return true;
    // Starting to block is the direction that can break a workflow: confirm
    // every way into it, following an enforcing Default included, unless no
    // rule would act.
    const resulting = next === 'follow' ? defaultMode : next;
    const acts = counts.block + counts.ask + counts.rewrite > 0;
    if (effective === 'observe' && resulting === 'enforce' && acts) {
      if (!(await ask({ title: m.guardrail_confirm_title(), message: confirmMessage, confirmLabel: m.tool_policy_start_blocking(), destructive: true }))) return false;
    }
    const visit = shown.visit;
    const { error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}', {
      params: { path: { id: profileId } },
      body: { tool_enforcement: next === 'follow' ? null : next },
    });
    if (error) {
      toast.error(m.tool_policy_mode_failed(), { body: extractError(error) });
      return false;
    }
    toast.success(next === 'observe' ? m.tool_policy_mode_observing() : m.tool_policy_mode_saved());
    // The workspace pickers mark an observing profile.
    void profileLists.load('tools');
    if (shown.isCurrent(visit)) await load();
    return true;
  }

  const caughtHref = $derived(
    thref(slug, auditHref({ badges: 'tool_block_not_applied,modified_not_applied,tool_asked', days: '7' }) /* drilldown-ok: a pointer to the week's not-applied rows, no figure */),
  );
  const where = $derived(
    profile?.is_default ? m.tool_policy_reach_layered() : m.guardrail_reach_profile(),
  );
  const confirmMessage = $derived.by(() => {
    const { block, ask, rewrite } = counts;
    return block === 1 ? m.tool_policy_confirm_one({ ask, rewrite, where }) : m.tool_policy_confirm_other({ block, ask, rewrite, where });
  });
  const observingText = $derived.by(() => {
    const { block, ask, rewrite } = counts;
    return block === 1 ? m.tool_policy_observing_one({ ask, rewrite }) : m.tool_policy_observing_other({ block, ask, rewrite });
  });
  // What following the Default means now.
  const followLabel = $derived(
    m.tool_policy_default_mode({ mode: defaultMode === 'enforce' ? m.guardrail_mode_block() : m.common_observe() }),
  );
</script>

{#if failure}
  <div class="mb-4"><ReadFailure title={m.tool_policy_mode_unread()} error={failure} onretry={() => void load()} /></div>
{:else if profile}
  <div class="card p-4 mb-4 space-y-3">
    <FormField label={m.common_mode()} help={m.tool_policy_mode_help()} for="tool-mode" class="max-w-md">
      <SelectInput id="tool-mode" value={choice} save={pick}>
        {#if canFollow}
          <option value="follow">{followLabel}</option>
        {/if}
        <option value="enforce">{m.tool_policy_option_block()}</option>
        <option value="observe">{m.tool_policy_option_observe()}</option>
      </SelectInput>
    </FormField>
    {#if effective === 'observe'}
      <FormError severity="warning">
        {observingText}
        {m.tool_policy_observing_note()}
        <a href={caughtHref} class="underline ml-1">{m.tool_policy_observing_link()}</a>
      </FormError>
    {/if}
  </div>
{/if}
