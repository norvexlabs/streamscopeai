<script lang="ts">
  // One upstream of an endpoint: the prefix of its names and what it lets through.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import Icon from '#lib/components/Icon.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { untrack } from 'svelte';

  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];
  type UpstreamRow = components['schemas']['McpUpstreamServerRow'];
  type VirtualRouteRow = components['schemas']['McpVirtualRouteRow'];
  type FilterShape = NonNullable<VirtualRouteRow['tools_filter']>;

  interface Props {
    open: boolean;
    /** The route to change, or `null` to attach an upstream. */
    editing: VirtualRouteRow | null;
    endpoint: Pick<VirtualServerRow, 'id' | 'slug'> | null;
    onclose: () => void;
    onsaved: () => void;
  }

  let { open, editing, endpoint, onclose, onsaved }: Props = $props();

  type FilterState = { mode: 'none' | 'allow' | 'deny'; list: string };
  type FilterKind = 'tools' | 'resources' | 'prompts';

  const uid = $props.id();
  const guard = useDirtyForm();

  function readFilter(f: VirtualRouteRow['tools_filter']): FilterState {
    if (f?.allow?.length) return { mode: 'allow', list: f.allow.join(', ') };
    if (f?.deny?.length) return { mode: 'deny', list: f.deny.join(', ') };
    return { mode: 'none', list: '' };
  }

  function writeFilter(f: FilterState): FilterShape | null {
    const items = f.list.split(/[\s,]+/).filter(Boolean);
    if (f.mode === 'none' || items.length === 0) return null;
    return f.mode === 'allow' ? { allow: items } : { deny: items };
  }

  function seed(route: VirtualRouteRow | null) {
    return {
      upstream_server_id: route?.upstream_server_id ?? '',
      prefix: route?.prefix ?? '',
      enabled: route?.enabled ?? true,
      tools: readFilter(route?.tools_filter),
      resources: readFilter(route?.resources_filter),
      prompts: readFilter(route?.prompts_filter),
    };
  }

  let form = $state(seed(null));
  let formError = $state('');
  let saving = $state(false);
  let advancedOpen = $state(false);

  // The upstreams to choose from: read when one is attached, never for a route
  // that exists, which keeps the one it has.
  let upstreams = $state<UpstreamRow[] | null>(null);
  let upstreamsFailure = $state('');
  const reads = new LatestRead();
  async function loadUpstreams() {
    const landed = reads.begin('upstreams');
    upstreamsFailure = '';
    try {
      const rows = await fetchAllPages<UpstreamRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/mcp/upstream-servers', { params: { query: { offset, limit } } }));
      if (landed()) upstreams = rows;
    } catch (e: unknown) {
      if (landed()) upstreamsFailure = extractError(e);
    }
  }

  // Before the fields render: they bind to what this sets.
  $effect.pre(() => {
    if (!open) return;
    const route = editing;
    untrack(() => {
      form = seed(route);
      advancedOpen = form.resources.mode !== 'none' || form.prompts.mode !== 'none';
      formError = '';
      guard.markClean();
      if (!route) {
        upstreams = null;
        void loadUpstreams();
      }
    });
  });

  async function save() {
    if (!endpoint) return;
    formError = '';
    saving = true;
    const values = {
      prefix: form.prefix.trim(),
      enabled: form.enabled,
      tools_filter: writeFilter(form.tools),
      resources_filter: writeFilter(form.resources),
      prompts_filter: writeFilter(form.prompts),
    };
    const { error } = editing
      ? await adminApi.PATCH('/api/v1/admin/mcp/virtual-routes/{id}', { params: { path: { id: editing.id } }, body: values })
      : await adminApi.POST('/api/v1/admin/mcp/virtual-routes', {
          body: { ...values, virtual_server_id: endpoint.id, upstream_server_id: form.upstream_server_id },
        });
    saving = false;
    if (error) {
      formError = extractError(error);
      return;
    }
    guard.markClean();
    onsaved();
  }
</script>

{#snippet filterFields(kind: FilterKind, label: string, none: string, example: string, help: string)}
  <fieldset class="space-y-2 rounded-lg border border-(--border) p-3">
    <legend class="px-1 text-sm font-medium text-(--text-primary)">{label}</legend>
    {#each [{ value: 'none', text: none }, { value: 'allow', text: m.mcp_route_allow() }, { value: 'deny', text: m.mcp_route_deny() }] as choice (choice.value)}
      <label class="flex items-center gap-2 text-sm text-(--text-primary)">
        <input type="radio" class="accent-(--accent)" bind:group={form[kind].mode} name="{uid}-{kind}" value={choice.value} onchange={guard.markDirty} />
        {choice.text}
      </label>
    {/each}
    {#if form[kind].mode !== 'none'}
      <TextInput mono aria-label={label} aria-describedby="{uid}-{kind}-help" placeholder={example} bind:value={form[kind].list} oninput={guard.markDirty} />
      <p id="{uid}-{kind}-help" class="text-xs text-(--text-tertiary)">{help}</p>
    {/if}
  </fieldset>
{/snippet}

<FormModal
  {open}
  title={editing ? m.mcp_route_edit_title() : m.mcp_route_new_title()}
  form={guard}
  {saving}
  error={formError}
  saveLabel={editing ? m.common_save() : m.destinations_attach()}
  saveDisabled={!form.upstream_server_id}
  saveDisabledHint={m.mcp_route_pick_upstream()}
  {onclose}
  onsave={save}
>
  <FormField label={m.mcp_endpoint()}>
    <p class="font-mono text-sm text-(--text-primary)">/mcp/{endpoint?.slug}</p>
  </FormField>

  {#if editing}
    <FormField label={m.mcp_route_upstream_locked()}>
      <p class="text-sm text-(--text-primary)">{editing.upstream_name}</p>
    </FormField>
  {:else if upstreamsFailure}
    <ReadFailure title={m.mcp_upstreams_load_failed()} error={upstreamsFailure} onretry={() => void loadUpstreams()} />
  {:else}
    <FormField label={m.mcp_upstream()} for="{uid}-upstream" help={upstreams?.length === 0 ? m.mcp_route_no_upstreams() : undefined}>
      <SelectInput id="{uid}-upstream" bind:value={form.upstream_server_id} onchange={guard.markDirty} disabled={!upstreams?.length}>
        <option value="">{upstreams ? m.mcp_route_pick_upstream() : m.common_loading()}</option>
        {#each upstreams ?? [] as u (u.id)}<option value={u.id}>{u.name}</option>{/each}
      </SelectInput>
    </FormField>
  {/if}

  <FormField label={m.mcp_route_prefix()} for="{uid}-prefix">
    <TextInput id="{uid}-prefix" mono placeholder={m.mcp_route_prefix_placeholder()} bind:value={form.prefix} oninput={guard.markDirty} />
    {#snippet help()}<RichText text={m.mcp_route_prefix_help()} />{/snippet}
  </FormField>

  {@render filterFields('tools', m.mcp_route_tools(), m.mcp_route_tools_none(), 'create_issue, list_pulls, …' /* i18n-ok: names of tools */, m.mcp_route_tools_help())}

  <div class="rounded-lg border border-(--border)">
    <button
      type="button"
      class="flex w-full items-center gap-2 px-3 py-2 text-left text-sm text-(--text-primary) hover:bg-(--bg-elevated)"
      aria-expanded={advancedOpen}
      onclick={() => (advancedOpen = !advancedOpen)}
    >
      <span class={['shrink-0 transition-transform', advancedOpen && 'rotate-90']}><Icon name="chevronRight" size="xs" color="var(--text-tertiary)" /></span>
      <span class="flex-1">{m.mcp_route_advanced()}</span>
      {#if !advancedOpen && (form.resources.mode !== 'none' || form.prompts.mode !== 'none')}
        <span class="text-xs text-(--accent)">{m.mcp_route_configured()}</span>
      {/if}
    </button>
    {#if advancedOpen}
      <div class="space-y-3 px-3 pb-3 pt-1">
        {@render filterFields('resources', m.mcp_route_resources(), m.mcp_route_none(), 'resource://repo/main, …' /* i18n-ok: an address */, m.mcp_route_resources_help())}
        {@render filterFields('prompts', m.mcp_route_prompts(), m.mcp_route_none(), 'summarise_pr, …' /* i18n-ok: the name of a prompt */, m.mcp_route_prompts_help())}
      </div>
    {/if}
  </div>

  <ToggleSetting label={m.common_enabled()} bind:value={form.enabled} onValueChange={guard.markDirty} />
</FormModal>
