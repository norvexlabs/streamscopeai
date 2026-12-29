<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /**
   * An export profile's rules: when a session is sent, where, and how much of
   * it. A Layered profile also sends what the Default sends; those rules are
   * shown first and are changed on the Default.
   */
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { guardUnsaved } from '#lib/draft.svelte.js';
  import { expertName } from '#lib/expertQuestions.js';
  import { toast } from '#lib/toast.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';
  import {
    CATEGORIES, detects, LEVELS, newRule, ruleProblem, sameRules, TRIGGERS, triggerText, withDestination, withSends, withTrigger,
    type ContentLevel, type Destination, type ExportRule, type TriggerType,
  } from '#lib/exportRules.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ChipMultiSelect from '#lib/components/forms/ChipMultiSelect.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  interface Props {
    profileId: string;
    isDefault: boolean;
    standalone: boolean;
  }

  let { profileId, isDefault, standalone }: Props = $props();
  const slug = $derived(page.params.slug ?? '');
  const layered = $derived(!isDefault && !standalone);

  type Content = { destinations: Destination[]; experts: { value: string; label: string }[]; inherited: ExportRule[]; saved: ExportRule[] };
  const shown = new KeyedContent<Content>();
  const content = $derived(shown.value);
  let rules = $state<ExportRule[]>([]);
  let loadError = $state('');
  let saving = $state(false);

  const dirty = $derived(content !== null && !sameRules(rules, content.saved));
  const problems = $derived(rules.map(ruleProblem));

  async function rulesOf(id: string): Promise<ExportRule[]> {
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/export', { params: { path: { id } } });
    if (error || !data) throw new Error(extractError(error, m.export_rules_load_failed()));
    return data.rules;
  }

  async function load(id: string, withDefault: boolean) {
    const visit = shown.show(id);
    loadError = '';
    try {
      const [destinations, experts, detectors, saved, profiles] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/export/destinations', { params: { query: { offset, limit } } })),
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/experts', { params: { query: { offset, limit } } })),
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } })),
        rulesOf(id),
        withDefault
          ? fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind: 'export', offset, limit } } }))
          : Promise.resolve([]),
      ]);
      const base = profiles.find((p) => p.is_default);
      const inherited = base ? await rulesOf(base.id) : [];
      if (!shown.isCurrent(visit)) return;
      rules = structuredClone(saved);
      // A rule names either by its name alone: what a question of the guardrail flags is an alert too.
      const raisers = [
        ...experts.map((e) => ({ value: e.axis, label: expertName(e) })),
        ...detectors.filter((d) => d.kind === 'question' && !experts.some((e) => e.axis === d.name)).map((d) => ({ value: d.name, label: m.export_detector_option({ name: d.name }) })),
      ];
      shown.land(visit, { destinations, experts: raisers.sort((a, b) => a.label.localeCompare(b.label)), inherited, saved });
    } catch (e: unknown) {
      if (visit === shown.visit) loadError = e instanceof Error ? e.message : String(e);
    }
  }

  $effect(() => {
    const [id, withDefault] = [profileId, layered];
    untrack(() => void load(id, withDefault));
  });

  function discard() {
    if (content) rules = structuredClone($state.snapshot(content.saved));
  }

  // Leaving with unsaved changes asks first, but not while a save runs.
  guardUnsaved({
    get dirty() {
      return dirty && !saving;
    },
    discard,
  });

  /** What a rule sends, in its summary. */
  function sentText(rule: ExportRule): string {
    if (rule.sends === 'event') return m.export_line_event_only();
    const level = LEVELS.find((l) => l.value === rule.content_level)?.label.toLowerCase() ?? '';
    return rule.sends === 'both' ? m.export_line_and_event({ level }) : level;
  }

  const destination = (id: string) => content?.destinations.find((d) => d.id === id);

  function edit(i: number, rule: ExportRule) {
    rules[i] = rule;
  }

  async function save() {
    const visit = shown.visit;
    saving = true;
    const { data, error } = await adminApi.PUT('/api/v1/admin/profiles/{id}/export', {
      params: { path: { id: profileId } },
      body: { rules: $state.snapshot(rules) },
    });
    saving = false;
    if (error || !data) {
      toast.error(m.export_rules_save_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.export_rules_saved());
    if (!shown.isCurrent(visit) || !content) return;
    rules = structuredClone(data.rules);
    shown.land(visit, { ...content, saved: data.rules });
  }

  const numberOf = (text: string) => (text.trim() === '' ? NaN : Number(text));
</script>

{#snippet line(rule: ExportRule)}
  {m.export_line_when({ what: triggerText(rule.trigger) })} → <strong class="font-medium text-(--text-primary)">{destination(rule.destination_id)?.name ?? m.export_deleted_destination()}</strong>,
  {sentText(rule)}
{/snippet}

{#if loadError}
  <FormError message={loadError} />
{:else if !content}
  <Skeleton variant="card" />
{:else if content.destinations.length === 0}
  <p class="text-sm text-(--text-secondary)" data-testid="export-no-destination">
    <RichText text={m.export_no_product()} links={{ add: thref(slug, '/export?tab=destinations') }} />
  </p>
{:else}
  {#if content.inherited.length > 0}
    <section class="card p-5 mb-6">
      <h2 class="font-medium text-(--text-primary) mb-2">{m.export_from_default()}</h2>
      <ul class="space-y-1 text-sm text-(--text-secondary)">
        {#each content.inherited as rule (rule.id)}<li>{@render line(rule)}</li>{/each}
      </ul>
    </section>
  {/if}

  <section>
    <div class="flex items-end justify-between gap-4 mb-3">
      <div>
        <h2 class="font-medium text-(--text-primary)">{m.export_rules()}</h2>
        <p class="text-xs text-(--text-secondary) mt-1">
          {#if rules.length === 0 && content.inherited.length === 0}
            {m.export_rules_none()}
          {:else}
            {m.export_rules_help()}
          {/if}
        </p>
      </div>
      <button
        type="button"
        onclick={() => (rules = [...rules, newRule(content.destinations[0]?.id ?? '')])}
        disabled={saving}
        class="btn-primary px-3 py-1.5 text-xs"
      >{m.export_add_rule()}</button>
    </div>

    <div class="space-y-4">
      {#each rules as rule, i (i)}
        {const t = $derived(rule.trigger)}
        <div class="card p-5 space-y-4" data-testid="export-rule">
          <div class="flex items-start justify-between gap-4">
            <p class="text-sm text-(--text-secondary)">{@render line(rule)}</p>
            <button type="button" onclick={() => (rules = rules.filter((_, at) => at !== i))} disabled={saving}
              class="text-xs text-(--error) hover:underline shrink-0">{m.common_remove()}</button>
          </div>
          <div class="grid gap-4 md:grid-cols-2">
            <FormField label={m.export_when()} for={`rule-${i}-when`}>
              <SelectInput id={`rule-${i}-when`} disabled={saving}
                bind:value={() => t.type, (v: TriggerType) => edit(i, withTrigger(rule, v))}>
                {#each TRIGGERS as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
              </SelectInput>
            </FormField>
            <FormField label={m.export_send_to()} for={`rule-${i}-to`}>
              <SelectInput id={`rule-${i}-to`} disabled={saving}
                bind:value={() => rule.destination_id, (v: string) => edit(i, withDestination(rule, destination(v), v))}>
                {#each content.destinations as d (d.id)}<option value={d.id}>{d.enabled ? d.name : m.export_option_off({ name: d.name })}</option>{/each}
              </SelectInput>
            </FormField>

            {#if t.type === 'alert'}
              <FormField label={m.export_alert_level()} for={`rule-${i}-level`}>
                <SelectInput id={`rule-${i}-level`} disabled={saving}
                  bind:value={() => t.min_level, (v: typeof t.min_level) => edit(i, { ...rule, trigger: { ...t, min_level: v } })}>
                  <option value="info">{m.export_level_info_up()}</option>
                  <option value="minor">{m.export_level_minor_up()}</option>
                  <option value="major">{m.export_level_major()}</option>
                </SelectInput>
              </FormField>
              <FormField label={m.export_raisers()} help={m.export_raisers_help()}>
                <ChipMultiSelect options={content.experts} disabled={saving}
                  bind:selected={() => t.experts ?? [], (v) => edit(i, { ...rule, trigger: { ...t, experts: v } })} />
              </FormField>
            {:else if t.type === 'guardrail'}
              <FormField label={m.export_found()} help={m.export_found_help()}>
                <ChipMultiSelect options={[...CATEGORIES]} disabled={saving}
                  bind:selected={() => t.categories ?? [], (v) => edit(i, { ...rule, trigger: { ...t, categories: v } })} />
              </FormField>
              <ToggleSetting label={m.export_blocked_only()} description={m.export_blocked_only_help()} disabled={saving}
                bind:value={() => t.blocked_only ?? false, (v) => edit(i, { ...rule, trigger: { ...t, blocked_only: v } })} />
            {:else if t.type === 'sample'}
              <FormField label={m.export_share()} for={`rule-${i}-share`} help={m.export_share_help()}>
                <TextInput id={`rule-${i}-share`} inputmode="decimal" disabled={saving}
                  value={Number.isNaN(t.percent) ? '' : String(t.percent)}
                  onchange={(e) => edit(i, { ...rule, trigger: { ...t, percent: numberOf(e.currentTarget.value) } })} />
              </FormField>
            {/if}
          </div>

          {#if detects(t.type) && destination(rule.destination_id)?.accepts_events}
            <FormField label={m.export_what()} for={`rule-${i}-sends`}
              help={m.export_what_help()}>
              <SelectInput id={`rule-${i}-sends`} disabled={saving}
                bind:value={() => rule.sends, (v: ExportRule['sends']) => edit(i, withSends(rule, v))}>
                <option value="session">{m.export_what_session()}</option>
                <option value="event">{m.export_what_event()}</option>
                <option value="both">{m.export_what_both()}</option>
              </SelectInput>
            </FormField>
          {/if}
          {#if rule.sends !== 'event'}
            <FormField label={m.export_content()} for={`rule-${i}-content`} help={LEVELS.find((l) => l.value === rule.content_level)?.note}>
              <SelectInput id={`rule-${i}-content`} disabled={saving}
                bind:value={() => rule.content_level, (v: ContentLevel) => edit(i, { ...rule, content_level: v })}>
                {#each LEVELS as l (l.value)}<option value={l.value}>{l.label}</option>{/each}
              </SelectInput>
            </FormField>
            {#if rule.content_level === 'full'}
              <FormError severity="warning"
                message={m.export_full_warning({ name: destination(rule.destination_id)?.name ?? '' })} />
            {/if}
            {#if detects(t.type)}
              <ToggleSetting label={m.export_at_once()} description={m.export_at_once_help()} disabled={saving}
                bind:value={() => rule.at_once ?? false, (v) => edit(i, { ...rule, at_once: v })} />
            {/if}
          {/if}
          {#if problems[i]}<p class="text-xs text-(--error)" role="alert">{problems[i]}</p>{/if}
        </div>
      {/each}
    </div>
  </section>

  {#if dirty}
    <div class="sticky bottom-4 mt-6 flex items-center justify-between gap-4 px-4 py-3 rounded-xl border border-(--accent) bg-(--bg-secondary) shadow-(--shadow-pop)">
      <span class="text-sm text-(--text-primary)">{m.export_unsaved()}</span>
      <div class="flex gap-2">
        <button type="button" onclick={discard} disabled={saving} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary) disabled:opacity-50">{m.common_discard()}</button>
        <button type="button" onclick={save} disabled={saving || problems.some((p) => p !== null)} class="btn-primary py-1.5">{saving ? m.common_saving() : m.common_save()}</button>
      </div>
    </div>
  {/if}
{/if}
