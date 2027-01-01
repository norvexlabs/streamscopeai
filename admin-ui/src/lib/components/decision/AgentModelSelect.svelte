<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /**
   * The picker of a model called as the Agent workspace: the LLM of an expert
   * profile or of one expert, or the decision model of a question. One option per alias,
   * as the agent-models list returns it, with the routes behind it. Offers only
   * what the Agent workspace is granted, the routes the agent can call; a stored
   * value that is not granted stays shown with a warning, never silently replaced.
   */
  import type { AgentModelOption } from '#lib/api-types.js';
  import { thref } from '#lib/tenant.js';
  import { page } from '$app/state';
  import { agentWorkspaceId } from '#lib/scope.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  interface Props {
    /** The stored alias; `''` is the empty option (inherit / no override). */
    value: string;
    models: AgentModelOption[];
    /** Label of the `''` option; omitted when a model is required. */
    emptyLabel?: string;
    disabled?: boolean;
    id?: string;
    /** False while the model list could not be loaded: the stored value is
     *  then shown as is, never called unserved. */
    loaded?: boolean;
    /** What is chosen. */
    noun?: 'LLM' | 'decision model';
    onchange?: () => void;
  }

  let { value = $bindable(), models, emptyLabel, disabled = false, id, loaded = true, noun = 'LLM', onchange }: Props = $props();

  // Where the Agent workspace is given a model.
  const agent = $derived(agentWorkspaceId());
  const accessHref = $derived(thref(page.params.slug ?? '', agent ? `/workspaces/${agent}?tab=access` : '/workspaces'));

  const grantedTargets = (m: AgentModelOption) => m.targets.filter((t) => t.granted_to_agent);

  function optionLabel(option: AgentModelOption): string {
    const targets = grantedTargets(option);
    if (targets.length > 1) return m.model_select_routes({ alias: option.alias, count: targets.length });
    const t = targets[0];
    if (!t) return option.alias;
    return `${option.alias} · ${t.upstream_model === option.alias ? t.server_name : m.model_select_via({ model: t.upstream_model, server: t.server_name })}`;
  }

  // The agent resolves a stored value as an alias first, then as an upstream
  // model name. Only an alias match names the option the agent sends, so only
  // it carries the grant check; a model-name match lists the aliases serving it.
  // `models` stays the whole list for these lookups, so a stored value that is
  // not granted is told apart from one that no longer resolves.
  const offered = $derived(models.filter((m) => m.granted_to_agent));
  const byAlias = $derived(value ? models.find((m) => m.alias === value) : undefined);
  const servingModel = $derived(
    value && !byAlias ? models.filter((m) => m.targets.some((t) => t.upstream_model === value)) : [],
  );
  const servingOffered = $derived(servingModel.filter((m) => m.granted_to_agent));
</script>

{#snippet give(text: string)}<a href={accessHref} class="underline">{text}</a>{/snippet}

<SelectInput bind:value {disabled} {id} {onchange}>
  {#if emptyLabel !== undefined}
    <option value="">{emptyLabel}</option>
  {/if}
  {#if value && !byAlias}
    <option value={value}>{servingModel.length > 0 ? m.model_select_model_name({ name: value }) : loaded ? m.model_select_not_served({ name: value }) : value}</option>
  {/if}
  {#if byAlias && !byAlias.granted_to_agent}
    <option value={byAlias.alias}>{m.model_select_not_granted({ alias: byAlias.alias })}</option>
  {/if}
  {#each offered as option (option.alias)}
    <option value={option.alias}>{optionLabel(option)}</option>
  {/each}
  {#if emptyLabel === undefined && !value}
    <!-- A model is required and none is stored: say so instead of a blank box. -->
    <option value="" disabled>{loaded && offered.length === 0 ? m.model_select_none_granted() : (noun === 'LLM' ? m.model_select_choose_llm() : m.model_select_choose_decision())}</option>
  {/if}
</SelectInput>

{#if !loaded}
  <!-- The caller says why the list is missing. -->
{:else if servingModel.length > 0}
  {#if servingOffered.length > 0}
    <p class="text-xs text-(--text-secondary) mt-1.5">
      {m.model_select_by_name({ aliases: servingOffered.map((o) => o.alias).join(', ') })}
    </p>
  {:else}
    <FormError severity="warning" class="mt-1.5">{m.model_select_no_grant_name()} {@render give(m.model_select_give())}.</FormError>
  {/if}
{:else if value && !byAlias}
  <FormError severity="warning" class="mt-1.5" message={m.model_select_no_route({ name: value })} />
{:else if byAlias && !byAlias.granted_to_agent}
  <FormError severity="warning" class="mt-1.5">{m.model_select_no_grant({ name: byAlias.alias })} {@render give(m.model_select_give())}.</FormError>
{:else if byAlias && grantedTargets(byAlias).length > 1}
  <p class="text-xs text-(--text-secondary) mt-1.5">
    {m.model_select_routes_to({ targets: grantedTargets(byAlias).map((t) => m.model_select_via({ model: t.upstream_model, server: t.server_name })).join(', ') })}
  </p>
{/if}
{#if loaded && offered.length === 0}
  <FormError severity="warning" class="mt-1.5">{noun === 'LLM' ? m.model_select_no_llm() : m.model_select_no_decision()} {@render give(m.model_select_give_one())}.</FormError>
{/if}
