<script lang="ts">
  import type { components } from '#lib/generated/api-types.js';
  import { m } from '#lib/paraglide/messages.js';
  import type { EdgeNode } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, updateSettings, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatTimeAgo, formatDateTime } from '#lib/formatters.js';
  import { useDirtyForm, usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { useLoadView } from '#lib/loadView.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import CopyTextButton from '#lib/components/CopyTextButton.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import Page from '#lib/components/page/Page.svelte';

  let edgeNodes = $state<EdgeNode[]>([]);
  let nodesLoading = $state(true);
  let nodesFailure = $state('');
  // The skeleton on a first load or a new scope only: a refresh keeps what
  // is shown (`#lib/loadView.js`), so an auto-refresh tick never blanks it.
  const nodesView = useLoadView(() => nodesLoading);

  // The log level of every gateway; null until it is read, and locked until then:
  // a choice made over an unknown level would replace it unseen.
  type LogLevel = NonNullable<components['schemas']['UpdateTenantSettings']['log_level']>;
  let logLevel = $state<LogLevel | null>(null);
  let levelFailure = $state('');

  const form = useDirtyForm();
  let showAddNode = $state(false);
  let newNodeName = $state('');
  let newNodeEndpoint = $state('');
  let addingNode = $state(false);
  let addError = $state('');
  let createdNodeToken = $state('');

  async function reloadAll() {
    await Promise.all([loadNodes(), loadLogLevel()]);
  }

  usePeriodicLoad(reloadAll, reloadAll);

  // Only the latest read lands: a refresh read before a save must not put the
  // old state back after the save.
  const levelReads = new LatestRead();
  async function loadLogLevel() {
    const landed = levelReads.begin('log-level');
    const { data, error } = await adminApi.GET('/api/v1/admin/settings');
    if (!landed()) return;
    levelFailure = error ? extractError(error) : '';
    if (data) logLevel = data.log_level;
  }

  async function saveLogLevel(next: LogLevel | null): Promise<boolean> {
    if (next === null) return false;
    // A read in flight before or during this save is older than it: neither
    // may land after it.
    levelReads.begin('log-level');
    const { error } = await updateSettings({ log_level: next });
    levelReads.begin('log-level');
    if (error) {
      toast.error(m.edge_log_level_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      await loadLogLevel();
      return false;
    }
    logLevel = next;
    toast.success(m.edge_log_level_set({ level: next }));
    return true;
  }

  const nodeReads = new LatestRead();
  async function loadNodes() {
    const landed = nodeReads.begin('nodes');
    nodesLoading = true;
    try {
      const nodes = await fetchAllPages<EdgeNode>((offset, limit) =>
        adminApi.GET('/api/v1/admin/edge-nodes', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      edgeNodes = nodes;
      nodesFailure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      nodesFailure = extractError(e);
    }
    nodesLoading = false;
  }

  function openAddNode() {
    newNodeName = newNodeEndpoint = addError = '';
    form.markClean();
    showAddNode = true;
  }
  function closeAddNode() {
    form.markClean();
    showAddNode = false;
  }

  async function addNode() {
    addingNode = true;
    addError = '';
    const { data, error } = await adminApi.POST('/api/v1/admin/edge-nodes', {
      body: { name: newNodeName.trim(), endpoint: newNodeEndpoint.trim() || undefined },
    });
    addingNode = false;
    if (error || !data) {
      addError = extractError(error, m.edge_add_failed());
      return;
    }
    closeAddNode();
    createdNodeToken = data.token;
    toast.success(m.edge_created());
    await loadNodes();
  }

  async function deleteNode(node: EdgeNode) {
    if (!(await ask({ title: m.settings_delete_named({ name: node.name }), message: m.edge_delete_body(), confirmLabel: m.common_delete(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/edge-nodes/{id}', { params: { path: { id: node.id } } });
    if (error) {
      toast.error(m.edge_delete_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.edge_deleted());
    await loadNodes();
  }
</script>

<Page title={m.nav_admin_edge_nodes()} subtitle={m.edge_subtitle()}>
  {#snippet actions()}
    <label class="flex items-center gap-2 text-xs text-(--text-secondary)" title={m.edge_log_level_help()}>{m.edge_log_level()}
      <SelectInput value={logLevel} save={saveLogLevel} disabled={logLevel === null} fluid={false}>
        <option value="error">{m.edge_level_error()}</option>
        <option value="warn">{m.edge_level_warn()}</option>
        <option value="info">{m.edge_level_info()}</option>
        <option value="debug">{m.edge_level_debug()}</option>
      </SelectInput>
    </label>
    <button type="button" onclick={openAddNode} class="btn-primary">{m.edge_add_plus()}</button>
  {/snippet}

  {#if levelFailure}
    <ReadFailure title={m.edge_log_level_unread()} error={levelFailure} onretry={() => void loadLogLevel()} />
  {/if}

  <!-- A failed refresh keeps the nodes read before, under what it says. -->
  {#if nodesFailure && edgeNodes.length > 0}
    <ReadFailure title={m.edge_load_failed()} error={nodesFailure} onretry={() => void loadNodes()} />
  {/if}
  <ListCard
    loading={nodesView.skeleton}
    error={edgeNodes.length > 0 ? '' : nodesFailure}
    errorTitle={m.edge_load_failed()}
    onretry={() => void loadNodes()}
    empty={edgeNodes.length === 0}
    emptyTitle={m.edge_empty()}
    emptyBody={m.edge_empty_body()}
  >
    {#each edgeNodes as node (node.id)}
      <ListRow testid="edge-node" name={node.name} code={node.endpoint || undefined}>
        {#snippet badges()}
          {#if node.is_connected}
            <StatusChip label={m.edge_online()} icon="checkCircle" tone="success" status="online" />
            {#if node.synced}
              <StatusChip label={m.edge_synced()} icon="check" tone="success" status="synced" />
            {:else}
              <StatusChip label={m.edge_out_of_sync()} icon="triangleAlert" tone="warning" status="out_of_sync" />
            {/if}
            {#if node.connected_instances > 1}
              <TagBadge color="blue" title={m.edge_replicas_tip()}>{m.edge_replicas({ count: node.connected_instances })}</TagBadge>
            {/if}
          {:else}
            <StatusChip label={m.edge_offline()} icon="errorCircle" tone="error" status="offline" />
          {/if}
        {/snippet}
        {#snippet figures()}
          <span title={node.last_sync_at ? formatDateTime(node.last_sync_at) : ''}>
            <span class="text-(--text-tertiary)">{m.edge_last_sync()}</span>
            {node.last_sync_at ? formatTimeAgo(node.last_sync_at) : m.common_never()}
          </span>
        {/snippet}
        {#snippet actions()}
          <RowMenu name={node.name} actions={[{ label: m.common_delete(), run: () => void deleteNode(node), danger: true }]} />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</Page>

<FormModal
  open={showAddNode}
  title={m.edge_add()}
  {form}
  saving={addingNode}
  error={addError}
  saveLabel={m.common_add()}
  saveDisabled={!newNodeName.trim()}
  onclose={closeAddNode}
  onsave={addNode}
  maxWidth="max-w-lg"
>
  <FormField label={m.edge_node_name()} for="edge-name">
    <TextInput id="edge-name" bind:value={newNodeName} oninput={form.markDirty} placeholder={m.edge_name_example()} />
  </FormField>
  <FormField label={m.edge_endpoint()} for="edge-endpoint">
    {#snippet hint()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}
    <TextInput id="edge-endpoint" mono bind:value={newNodeEndpoint} oninput={form.markDirty} placeholder={m.edge_endpoint_example()} />
  </FormField>
</FormModal>

<Modal open={createdNodeToken !== ''} title={m.edge_created()} onclose={() => (createdNodeToken = '')} maxWidth="max-w-lg">
  <div class="space-y-3 py-2">
    <FormError severity="warning" message={m.edge_token_once()} />
    <p class="text-xs text-(--text-secondary)"><RichText text={m.edge_token_help()} codeClass="text-(--accent)" /></p>
    <code class="block rounded-lg bg-(--bg-primary) px-3 py-3 font-mono text-sm text-(--text-primary) break-all select-all">{createdNodeToken}</code>
  </div>
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <CopyTextButton value={createdNodeToken} size="lg" />
      <button type="button" onclick={() => (createdNodeToken = '')} class="btn-primary">{m.common_done()}</button>
    </div>
  {/snippet}
</Modal>
