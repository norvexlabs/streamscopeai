<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { auditHref } from '#lib/deeplinks.js';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import { observedRuleCounts, type ObservedRuleCounts, type ToolEnforcementChoice } from '#lib/toolEnforcement.js';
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
  // The profile and its effective rule counts, as one visit of its id: an
  // answer for a profile the page has since left is dropped.
  // `counts` is null when the rules could not be read: never taken for zero.
  type Shown = {
    profile: Profile;
    counts: ObservedRuleCounts | null;
    /** null when the Default could not be read: never assumed. */
    defaultMode: 'enforce' | 'observe' | null;
  };
  const shown = new KeyedContent<Shown>();
  const profile = $derived(shown.value?.profile ?? null);
  const counts = $derived(shown.value?.counts ?? null);
  let saving = $state(false);
  let confirmEnforce = $state<ToolEnforcementChoice | null>(null);

  // A Layered profile may follow the Default; the Default and a Standalone
  // profile always run in their own mode.
  const canFollow = $derived(!!profile && !profile.is_default && !profile.standalone);
  const effective = $derived(profile?.effective_tool_enforcement ?? 'observe');
  // No value of its own: a Layered profile follows the Default; the Default or
  // a Standalone runs in the mode that reads as (Observe).
  const choice = $derived<ToolEnforcementChoice>(profile?.tool_enforcement ?? (canFollow ? 'follow' : effective));

  // The select's value: the saved choice, put back when a confirmation is
  // declined.
  let selected = $state<ToolEnforcementChoice>('follow');
  $effect(() => {
    selected = choice;
  });

  $effect(() => {
    observing = effective === 'observe';
  });

  async function load() {
    const asked = profileId;
    const visit = shown.show(asked);
    const [{ data, error }, rules, list] = await Promise.all([
      adminApi.GET('/api/v1/admin/profiles/{id}', { params: { path: { id: asked } } }),
      fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/tool-rules', { params: { query: { offset, limit, profile_id: asked } } }),
      ).catch(() => null),
      adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind: 'tools', offset: 0, limit: 200 } } }),
    ]);
    if (error || !data) {
      shown.land(visit, null);
      return;
    }
    const defaultMode = list.error ? null : (list.data?.items.find((p) => p.is_default)?.effective_tool_enforcement ?? null);
    shown.land(visit, { profile: data, counts: rules ? observedRuleCounts(rules) : null, defaultMode });
  }

  $effect(() => {
    if (profileId) void load();
  });

  function pick(next: ToolEnforcementChoice) {
    if (next === choice) return;
    // Starting to block is the direction that can break a workflow: confirm
    // every way into it — following an enforcing Default included — unless
    // the rules were counted and none would act.
    // Following a Default whose mode could not be read may start enforcing.
    const resulting = next === 'follow' ? (shown.value?.defaultMode ?? 'enforce') : next;
    const noneWouldAct = counts !== null && counts.block === 0 && counts.ask === 0 && counts.rewrite === 0;
    if (effective === 'observe' && resulting === 'enforce' && !noneWouldAct) {
      confirmEnforce = next;
      return;
    }
    void save(next);
  }

  async function save(next: ToolEnforcementChoice) {
    confirmEnforce = null;
    const visit = shown.visit;
    saving = true;
    const { error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}', {
      params: { path: { id: profileId } },
      body: { tool_enforcement: next === 'follow' ? null : next },
    });
    saving = false;
    if (!shown.isCurrent(visit)) return;
    if (error) {
      toast.error(m.tool_policy_mode_failed(), { body: extractError(error) });
      // The select shows the saved mode, not the one that was refused.
      selected = choice;
      return;
    }
    toast.success(next === 'observe' ? m.tool_policy_mode_observing() : m.tool_policy_mode_saved());
    // The workspace pickers mark an observing profile.
    void profileLists.load('tools');
    await load();
  }

  const caughtHref = $derived(
    thref(slug, auditHref({ badges: 'tool_block_not_applied,modified_not_applied,tool_asked', days: '7' }) /* drilldown-ok: a pointer to the week's not-applied rows, no figure */),
  );
  const where = $derived(
    profile?.is_default ? m.tool_policy_reach_layered() : m.guardrail_reach_profile(),
  );
  const confirmMessage = $derived.by(() => {
    if (!counts) return m.tool_policy_confirm_unknown({ where });
    const { block, ask, rewrite } = counts;
    return block === 1 ? m.tool_policy_confirm_one({ ask, rewrite, where }) : m.tool_policy_confirm_other({ block, ask, rewrite, where });
  });
  const observingText = $derived.by(() => {
    if (!counts) return m.tool_policy_observing();
    const { block, ask, rewrite } = counts;
    return block === 1 ? m.tool_policy_observing_one({ ask, rewrite }) : m.tool_policy_observing_other({ block, ask, rewrite });
  });
  // What following the Default means now.
  const followLabel = $derived(
    shown.value?.defaultMode
      ? m.tool_policy_default_mode({ mode: shown.value.defaultMode === 'enforce' ? m.guardrail_mode_block() : m.common_observe() })
      : m.tool_policy_follow_default(),
  );
</script>

{#if profile}
  <div class="card p-4 mb-4">
    <label class="block max-w-md">
      <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">{m.common_mode()}</span>
      <span class="block text-xs text-(--text-secondary) mt-0.5">
        {m.tool_policy_mode_help()}
      </span>
      <SelectInput
        bind:value={selected}
        disabled={saving}
        class="mt-1.5"
        onchange={() => pick(selected)}
      >
        {#if canFollow}
          <option value="follow">{followLabel}</option>
        {/if}
        <option value="enforce">{m.tool_policy_option_block()}</option>
        <option value="observe">{m.tool_policy_option_observe()}</option>
      </SelectInput>
    </label>
    {#if effective === 'observe'}
      <p class="text-xs mt-3 px-3 py-2 rounded-lg bg-(--warning-bg) text-(--warning) border border-(--warning-border)">
        {observingText}
        {m.tool_policy_observing_note()}
        <a href={caughtHref} class="underline ml-1">{m.tool_policy_observing_link()}</a>
      </p>
    {/if}
  </div>
{/if}

<ConfirmDialog
  open={confirmEnforce !== null}
  title={m.guardrail_confirm_title()}
  message={confirmMessage}
  confirmLabel={m.tool_policy_start_blocking()}
  destructive
  onconfirm={() => confirmEnforce && void save(confirmEnforce)}
  oncancel={() => {
    confirmEnforce = null;
    selected = choice;
  }}
/>
