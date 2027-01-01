<script lang="ts">
  // The rules of one tool-policy profile, in the order they run.
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { m } from '#lib/paraglide/messages.js';
  import type { components } from '#lib/generated/api-types.js';
  import type { FilterChip } from '#lib/browse/filterChips.js';
  import type { IconName, Tone } from '#lib/icons.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages, restoredText } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { CONFIG_USAGE_WINDOW_DAYS } from '#lib/constants.js';
  import { formatNumber, formatTimeAgo } from '#lib/formatters.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import { conditionText, matchesRule } from '#lib/toolRules.js';
  import { RISKS, RULE_ACTIONS, riskLabel } from '#lib/toolRuleWords.js';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import FrameworkChip from '#lib/components/FrameworkChip.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import RuleEditModal from '#lib/components/RuleEditModal.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type ToolRule = components['schemas']['Rule'];
  type ToolRuleListRow = components['schemas']['ToolRuleListItem'];
  type SecurityFramework = components['schemas']['SecurityFramework'];

  interface Props {
    /** The profile whose effective rule set is shown: for a Layered profile the
     *  Default's rules and its own; for the Default or a Standalone, its own. */
    profileId: string;
    /** The Default a Layered profile builds on: its rules are read-only here. */
    inheritsFrom: string | null;
    /** The Default holds the built-in rules: it alone can have them back one by one. */
    isDefault: boolean;
    /** The profile observes: its block, ask and rewrite rules are recorded, not
     *  applied, and their chips say so. */
    observing?: boolean;
  }

  let { profileId, inheritsFrom, isDefault, observing = false }: Props = $props();

  let toolRules = $state<ToolRuleListRow[]>([]);
  let loading = $state(true);
  let failure = $state('');

  let filterQ = $state('');
  let filterRisk = $state('');
  let filterAction = $state('');
  let filterSource = $state<'' | 'builtin' | 'custom'>('');
  let filterEnabled = $state<'' | 'enabled' | 'disabled'>('');

  let editModalOpen = $state(false);
  let editingRule = $state<ToolRule | null>(null);

  let frameworks = $state<SecurityFramework[]>([]);
  let selectedFramework = $state<SecurityFramework | null>(null);

  const reads = new LatestRead();
  async function loadToolRules() {
    const landed = reads.begin(profileId);
    try {
      const rules = await fetchAllPages<ToolRuleListRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/tool-rules', {
          // A configuration page has no period of its own: the usage of a rule is
          // read over a fixed recent window.
          params: { query: { offset, limit, profile_id: profileId, days: CONFIG_USAGE_WINDOW_DAYS } },
        }));
      if (!landed()) return;
      toolRules = rules;
      failure = '';
      loading = false;
      openLinkedRule();
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
      loading = false;
    }
  }

  // `?rule_id=`: the link of a blocked call opens its rule, once.
  let linkOpened = false;
  function openLinkedRule() {
    const id = page.url.searchParams.get('rule_id');
    if (linkOpened || !id) return;
    linkOpened = true;
    const rule = toolRules.find((r) => r.id === id);
    if (rule) openEditRule(rule);
  }

  async function loadFrameworks() {
    const { data, error } = await adminApi.GET('/api/v1/admin/security-frameworks');
    if (data) frameworks = data.frameworks;
    else toast.error(extractError(error));
  }

  onMount(() => {
    void loadToolRules();
    void loadFrameworks();
  });

  function openCreateRule() {
    editingRule = null;
    editModalOpen = true;
  }

  function openEditRule(rule: ToolRule) {
    editingRule = rule;
    editModalOpen = true;
  }

  function handleRuleSaved() {
    toast.success(editingRule ? m.tool_rule_updated() : m.tool_rule_created());
    void loadToolRules();
  }

  /** Gives this profile its own copy of an inherited rule, and opens it. */
  async function customizeHere(rule: ToolRule) {
    const { data, error } = await adminApi.POST('/api/v1/admin/tool-rules/{id}/actions/customize', {
      params: { path: { id: rule.id } },
      body: { profile_id: profileId },
    });
    if (error) {
      toast.error(m.tool_rule_customize_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.tool_rule_customized());
    await loadToolRules();
    openEditRule(data);
  }

  async function toggleEnabled(rule: ToolRule, enabled: boolean): Promise<void> {
    const { error } = await adminApi.PATCH('/api/v1/admin/tool-rules/{id}', { params: { path: { id: rule.id } }, body: { enabled } });
    if (error) toast.error(m.tool_rule_toggle_failed(), { body: extractError(error) });
    else await loadToolRules();
  }

  /** The rule a move goes past: the next one shown. Rules run by priority
   *  first, so a move never crosses to another priority. */
  function neighbour(rule: ToolRule, direction: -1 | 1): ToolRuleListRow | undefined {
    const other = filteredRules[filteredRules.findIndex((r) => r.id === rule.id) + direction];
    return other?.priority === rule.priority ? other : undefined;
  }

  async function moveRule(rule: ToolRule, direction: -1 | 1) {
    const other = neighbour(rule, direction);
    if (!other) return;
    const { error } = await adminApi.PATCH('/api/v1/admin/tool-rules/{id}', {
      params: { path: { id: rule.id } },
      body: { place: direction < 0 ? { before: other.id } : { after: other.id } },
    });
    if (error) toast.error(m.tool_rule_reorder_failed(), { body: extractError(error) });
    else await loadToolRules();
  }

  async function removeRule(rule: ToolRule) {
    const name = rule.title || rule.id;
    const copy = !!rule.forked_from;
    const yes = await ask(copy
      ? { title: m.tool_rule_revert(), message: m.tool_rule_revert_body({ name }), confirmLabel: m.tool_rule_revert(), destructive: true }
      : { title: m.tool_rule_delete_title(), message: rule.is_builtin ? m.tool_rule_delete_builtin({ name }) : m.tool_rule_delete_body({ name }), confirmLabel: m.common_delete(), destructive: true });
    if (!yes) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/tool-rules/{id}', { params: { path: { id: rule.id } } });
    if (error) {
      toast.error(m.common_delete_failed(), { body: extractError(error) });
      return;
    }
    toast.success(copy ? m.tool_rule_reverted() : m.tool_rule_deleted());
    await loadToolRules();
  }

  async function resetBuiltins() {
    if (!(await ask({ title: m.tool_rule_reset_title(), message: m.tool_rule_reset_body(), confirmLabel: m.tool_rule_reset_title(), destructive: true }))) return;
    const { data, error } = await adminApi.POST('/api/v1/admin/tool-rules/actions/reset', {});
    if (error) {
      toast.error(m.tool_rule_reset_failed(), { body: extractError(error) });
      return;
    }
    toast.success(restoredText(data) ?? m.tool_rule_builtins_restored());
    await loadToolRules();
  }

  const frameworkById = (id: string) => frameworks.find((f) => f.id === id);
  function openFrameworkDrawer(id: string) {
    selectedFramework = frameworkById(id) ?? { id, framework: 'unknown', version: '', title: id, summary: m.tool_rule_framework_unknown(), tool_risk_hints: [] };
  }

  const filteredRules = $derived(toolRules.filter((r) => matchesRule(r, { q: filterQ, risk: filterRisk, action: filterAction, source: filterSource, state: filterEnabled })));
  const chips = $derived<FilterChip[]>([
    ...(filterSource ? [{ keys: ['source'], label: m.tool_rule_filter_source(), text: filterSource === 'builtin' ? m.tool_rule_builtin() : m.tool_rule_custom() }] : []),
    ...(filterEnabled ? [{ keys: ['state'], label: m.common_status(), text: filterEnabled === 'enabled' ? m.tool_rule_state_enabled() : m.tool_rule_state_disabled() }] : []),
  ]);
  function clearFilters() {
    filterQ = filterRisk = filterAction = filterSource = filterEnabled = '';
  }

  const RISK_TONE: Record<string, Tone> = { danger: 'error', caution: 'warning', safe: 'success' };
  const RISK_ICON: Record<string, IconName> = { danger: 'blocked', caution: 'errorCircle', safe: 'checkCircle' };
  const ACTION_COLOR: Record<ToolRule['action']['kind'], TagColor> = {
    block: 'rose', ask: 'amber', replace: 'violet', substitute: 'teal', intercept_only: 'blue', classify: 'neutral',
  };
  const OBSERVED_HINT: Partial<Record<ToolRule['action']['kind'], () => string>> = {
    block: m.tool_rule_observed_block_hint, ask: m.tool_rule_observed_ask_hint, replace: m.tool_rule_observed_replace_hint,
  };
  /** What an action's chip says, and why, in a profile that observes or not. */
  function actionChip(kind: ToolRule['action']['kind']): { text: string; title?: string } {
    const observed = observing ? OBSERVED_HINT[kind] : undefined;
    if (observed) return { text: m.tool_rule_observed({ action: RULE_ACTIONS[kind] }), title: observed() };
    return { text: RULE_ACTIONS[kind], title: kind === 'ask' ? m.tool_rule_ask_hint() : undefined };
  }
  /** Where a rule applies, on one line. */
  function reach(r: ToolRule): string {
    return [
      `${r.phase} / ${r.scope}`,
      r.model_filter && m.tool_rule_model_chip({ filter: r.model_filter }),
      r.app_filter && m.tool_rule_app_chip({ filter: r.app_filter }),
      r.mcp_server_filter && `mcp:${r.mcp_server_filter}`,
      r.a2a_agent_filter && `a2a:${r.a2a_agent_filter}`,
    ].filter(Boolean).join(' · ');
  }
  function activity(r: ToolRuleListRow): string {
    if (r.call_count_window === 0) return m.tool_rule_no_activity();
    return [
      r.call_count_window === 1 ? m.tool_rule_calls_one() : m.tool_rule_calls_other({ count: formatNumber(r.call_count_window) }),
      r.tool_count_window === 1 ? m.tool_rule_tools_one() : m.tool_rule_tools_other({ count: formatNumber(r.tool_count_window) }),
      r.last_seen && formatTimeAgo(r.last_seen),
    ].filter(Boolean).join(' · ');
  }
  const conditions = (r: ToolRule): string =>
    (r.match ?? []).map(conditionText).reduce((first, next) => (first ? m.tool_rule_and({ first, next }) : next), '') || m.tool_rule_catch_all();
</script>

<div class="mb-3 flex flex-wrap items-start justify-between gap-3">
  <p class="max-w-3xl grow basis-80 text-sm text-(--text-secondary)">
    {#if inheritsFrom}<RichText text={m.tool_rule_order_layered()} />{:else}{m.tool_rule_order_own()}{/if}
  </p>
  <div class="flex shrink-0 items-center gap-2">
    {#if isDefault}<button type="button" onclick={resetBuiltins} class="btn-secondary">{m.tool_rule_reset_button()}</button>{/if}
    <button type="button" onclick={openCreateRule} class="btn-primary">{m.tool_rule_add()}</button>
  </div>
</div>

<FilterBar
  class="mb-3"
  active={chips}
  dirty={!!(filterQ || filterRisk || filterAction)}
  onremove={(chip) => { if (chip.keys[0] === 'source') filterSource = ''; else filterEnabled = ''; }}
  onclear={clearFilters}
>
  <FilterField label={m.tool_rule_search()} class="min-w-50 flex-1">
    <FilterInput bind:value={filterQ} label={m.tool_rule_search()} placeholder={m.tool_rule_search_placeholder()} />
  </FilterField>
  <FilterField label={m.tool_rule_risk()} class="min-w-32">
    <SelectInput bind:value={filterRisk}>
      <option value="">{m.tool_rule_all_risks()}</option>
      {#each RISKS as r (r.value)}<option value={r.value}>{r.label}</option>{/each}
    </SelectInput>
  </FilterField>
  <FilterField label={m.tool_rule_action()} class="min-w-36">
    <SelectInput bind:value={filterAction}>
      <option value="">{m.tool_rule_all_actions()}</option>
      {#each Object.entries(RULE_ACTIONS) as [value, label] (value)}<option {value}>{label}</option>{/each}
    </SelectInput>
  </FilterField>
  {#snippet more()}
    <FilterField label={m.tool_rule_filter_source()}>
      <SelectInput bind:value={filterSource}>
        <option value="">{m.tool_rule_all_sources()}</option>
        <option value="builtin">{m.tool_rule_builtin()}</option>
        <option value="custom">{m.tool_rule_custom()}</option>
      </SelectInput>
    </FilterField>
    <FilterField label={m.common_status()}>
      <SelectInput bind:value={filterEnabled}>
        <option value="">{m.tool_rule_all_states()}</option>
        <option value="enabled">{m.tool_rule_state_enabled()}</option>
        <option value="disabled">{m.tool_rule_state_disabled()}</option>
      </SelectInput>
    </FilterField>
  {/snippet}
</FilterBar>

{#if !loading && !failure && toolRules.length > 0}
  <p class="mb-2 text-xs text-(--text-tertiary)" data-testid="rule-count">
    {#if filteredRules.length !== toolRules.length}
      <RichText text={m.tool_rule_showing({ shown: filteredRules.length, total: toolRules.length })} />
    {:else}
      <RichText text={toolRules.length === 1 ? m.tool_rule_count_one() : m.tool_rule_count_other({ count: toolRules.length })} />
    {/if}
  </p>
{/if}

<ListCard
  {loading}
  error={failure}
  errorTitle={m.tool_rule_load_failed()}
  onretry={() => void loadToolRules()}
  empty={filteredRules.length === 0}
  emptyTitle={toolRules.length === 0 ? m.tool_rule_none() : m.tool_rule_none_match()}
  emptyBody={toolRules.length === 0 ? m.tool_rule_none_hint() : undefined}
>
  {#each filteredRules as rule (rule.id)}
    {const inherited = $derived(inheritsFrom !== null && rule.profile_id === inheritsFrom)}
    {const on = $derived(rule.enabled ?? true)}
    {const act = $derived(actionChip(rule.action.kind))}
    {const name = $derived(rule.title || rule.id)}
    <ListRow id="rule-{rule.id}" testid="tool-rule" {name} code={rule.title ? rule.id : undefined} description={rule.description} off={!on} onopen={inherited ? undefined : () => openEditRule(rule)}>
      {#snippet badges()}
        <StatusChip label={riskLabel(rule.risk)} icon={RISK_ICON[rule.risk] ?? 'info'} tone={RISK_TONE[rule.risk] ?? 'neutral'} status={rule.risk} />
        <TagBadge color={ACTION_COLOR[rule.action.kind]} title={act.title}>{act.text}</TagBadge>
        {#if rule.outside_sandbox_only}<TagBadge title={m.tool_rule_outside_hint()}><Icon name="sandboxOff" size="xs" />&nbsp;{m.tool_rule_chip_outside()}</TagBadge>{/if}
        {#if rule.is_builtin}<TagBadge>{m.tool_rule_chip_builtin()}</TagBadge>{/if}
        {#if rule.forked_from}<TagBadge color="amber">{m.tool_rule_chip_customized()}</TagBadge>
        {:else if inherited}<TagBadge color="teal">{m.tool_rule_chip_inherited()}</TagBadge>{/if}
        {#each rule.framework_refs ?? [] as ref, i (i)}
          <FrameworkChip id={ref} title={frameworkById(ref)?.title} compact onselect={openFrameworkDrawer} />
        {/each}
      {/snippet}
      {#snippet about()}
        <p class="mt-0.5 truncate font-mono text-xs text-(--text-secondary)" title={conditions(rule)}>{conditions(rule)}</p>
        <p class="mt-0.5 text-xs text-(--text-tertiary)">{reach(rule)} · {activity(rule)}</p>
      {/snippet}
      {#snippet actions()}
        {#if inherited}
          <button type="button" onclick={() => customizeHere(rule)} class="text-xs text-(--accent) hover:underline">{m.tool_rule_customize()}</button>
        {:else}
          <Switch size="sm" label={m.mcp_enable_name({ name })} checked={on} save={(next) => toggleEnabled(rule, next)} />
          <RowMenu {name} actions={[
            { label: m.common_edit(), run: () => openEditRule(rule) },
            { label: m.tool_rule_move_up(), run: () => void moveRule(rule, -1), disabled: !neighbour(rule, -1) },
            { label: m.tool_rule_move_down(), run: () => void moveRule(rule, 1), disabled: !neighbour(rule, 1) },
            { label: rule.forked_from ? m.tool_rule_revert() : m.common_delete(), run: () => void removeRule(rule), danger: true },
          ]} />
        {/if}
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

<RuleEditModal
  open={editModalOpen}
  initial={editingRule}
  {profileId}
  onclose={() => (editModalOpen = false)}
  onsaved={handleRuleSaved}
/>

<Modal open={!!selectedFramework} title={selectedFramework ? `${selectedFramework.id}: ${selectedFramework.title}` : ''} onclose={() => selectedFramework = null}>
  <div class="py-2 space-y-3 text-sm">
    {#if selectedFramework}
      <div class="flex flex-wrap items-center gap-2">
        <TagBadge class="font-mono">{selectedFramework.framework}</TagBadge>
        {#if selectedFramework.version}
          <TagBadge>v{selectedFramework.version}</TagBadge>
        {/if}
      </div>
      <p class="text-(--text-secondary) leading-relaxed">{selectedFramework.summary}</p>
      {#if selectedFramework.tool_risk_hints && selectedFramework.tool_risk_hints.length > 0}
        <div>
          <div class="text-xs text-(--text-secondary) font-medium mb-1">{m.tool_rule_risk_hints()}</div>
          <ul class="list-disc pl-5 text-xs text-(--text-secondary) space-y-1">
            {#each selectedFramework.tool_risk_hints as hint}
              <li>{hint}</li>
            {/each}
          </ul>
        </div>
      {/if}
    {/if}
  </div>
</Modal>
