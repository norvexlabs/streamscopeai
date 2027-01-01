<script lang="ts">
  // The paths a downstream provider forwards as they are. Read when the section opens.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { DownstreamProvider } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { toast } from '#lib/toast.svelte.js';
  import Icon from '#lib/components/Icon.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type RoutePolicy = components['schemas']['RoutePolicyRow'];

  interface Props {
    provider: DownstreamProvider;
  }
  let { provider }: Props = $props();

  const uid = $props.id();
  let open = $state(false);
  /** `null` until they are read. */
  let paths = $state<RoutePolicy[] | null>(null);
  let failure = $state('');

  let adding = $state(false);
  let newPath = $state('');
  let addError = $state('');
  let saving = $state(false);

  function toggle() {
    open = !open;
    if (open && !paths) void load();
  }

  async function load() {
    try {
      paths = await fetchAllPages<RoutePolicy>((offset, limit) =>
        adminApi.GET('/api/v1/admin/route-policies', { params: { query: { downstream_id: provider.id, offset, limit } } }),
      );
      failure = '';
    } catch (e: unknown) {
      failure = extractError(e);
    }
  }

  function closeAdd() {
    adding = false;
    newPath = '';
    addError = '';
  }

  async function add() {
    const path = newPath.trim();
    if (!path || saving) return;
    saving = true;
    const { error } = await adminApi.POST('/api/v1/admin/route-policies', { body: { downstream_id: provider.id, path_pattern: path, enabled: true } });
    saving = false;
    if (error) {
      addError = extractError(error, m.llm_create_failed());
      return;
    }
    closeAdd();
    toast.success(m.llm_path_added());
    await load();
  }

  async function setEnabled(policy: RoutePolicy, enabled: boolean) {
    const { error } = await adminApi.PATCH('/api/v1/admin/route-policies/{id}', { params: { path: { id: policy.id } }, body: { enabled } });
    if (error) {
      toast.error(m.llm_path_toggle_failed(), { body: extractError(error) });
      return;
    }
    paths = (paths ?? []).map((p) => (p.id === policy.id ? { ...p, enabled } : p));
  }

  async function remove(policy: RoutePolicy) {
    const yes = await ask({
      title: m.llm_path_remove_title(),
      message: m.llm_path_remove_confirm({ path: policy.path_pattern, provider: provider.name }),
      confirmLabel: m.common_remove(),
      destructive: true,
    });
    if (!yes) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/route-policies/{id}', { params: { path: { id: policy.id } } });
    if (error) {
      toast.error(m.llm_path_remove_failed(), { body: extractError(error) });
      return;
    }
    paths = (paths ?? []).filter((p) => p.id !== policy.id);
    toast.success(m.llm_path_removed());
  }
</script>

<section>
  <button type="button" onclick={toggle} aria-expanded={open} class="flex items-center gap-2 text-xs font-medium text-(--text-secondary) hover:text-(--text-primary)">
    <span class={['shrink-0 transition-transform', open && 'rotate-90']}><Icon name="chevronRight" size="xs" color="var(--text-tertiary)" /></span>
    {paths ? m.llm_forwarded_paths_count({ count: paths.length }) : m.llm_forwarded_paths()}
  </button>

  {#if open}
    <div class="mt-3 space-y-3">
      <ListCard
        loading={!paths}
        error={failure}
        errorTitle={m.llm_paths_load_failed()}
        onretry={() => void load()}
        empty={paths?.length === 0}
        emptyTitle={m.llm_no_paths_title()}
        emptyBody={m.llm_no_paths_text()}
        label={m.llm_forwarded_paths()}
      >
        {#each paths ?? [] as policy (policy.id)}
          <ListRow name={policy.path_pattern} off={!policy.enabled}>
            {#snippet actions()}
              <Switch size="sm" checked={policy.enabled} label={m.llm_enable_name({ name: policy.path_pattern })} save={(next) => setEnabled(policy, next)} />
              <RowMenu name={policy.path_pattern} actions={[{ label: m.common_remove(), run: () => void remove(policy), danger: true }]} />
            {/snippet}
          </ListRow>
        {/each}
      </ListCard>

      {#if adding}
        <form class="space-y-2" onsubmit={(e) => { e.preventDefault(); void add(); }}>
          <FormField label={m.llm_col_path()} for="{uid}-path">
            <TextInput id="{uid}-path" bind:value={newPath} mono placeholder={'/v1/custom/path' /* i18n-ok: an example path */} />
          </FormField>
          <FormError message={addError} />
          <div class="flex items-center gap-2">
            <button type="submit" disabled={saving || !newPath.trim()} class="btn-primary">{saving ? m.common_saving() : m.common_save()}</button>
            <button type="button" onclick={closeAdd} class="btn-secondary">{m.common_cancel()}</button>
          </div>
        </form>
      {:else}
        <button type="button" onclick={() => (adding = true)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.llm_add_path()}</button>
      {/if}
    </div>
  {/if}
</section>
