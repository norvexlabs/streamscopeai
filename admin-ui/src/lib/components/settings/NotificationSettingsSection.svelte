<script lang="ts">
  // Settings → Notifications: the chat channels and webhooks this organisation's
  // notifications are sent to. The address is a secret: it is never read back.
  import { onMount } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { CHANNEL_KINDS, channelScope, kindOptions, type NotificationChannel, type NotificationKind } from '#lib/notifications.js';
  import { consoleScope } from '#lib/scope.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import CopyButton from '#lib/components/CopyButton.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ChipMultiSelect from '#lib/components/forms/ChipMultiSelect.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  let list = $state<NotificationChannel[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let testing = $state<string | null>(null);

  const blank = () => ({
    name: '',
    kind: 'slack' as NotificationChannel['kind'],
    url: '',
    severity: '1',
    everyKind: true,
    kinds: [] as NotificationKind[],
    everyWorkspace: true,
    workspaces: [] as string[],
    organisation: true,
    enabled: true,
  });
  const form = useDirtyForm();
  let editing = $state<{ open: boolean; channel: NotificationChannel | null }>({ open: false, channel: null });
  let draft = $state(blank());
  let saving = $state(false);
  let formError = $state<string | null>(null);
  let confirming = $state<{ what: 'delete' | 'secret'; channel: NotificationChannel } | null>(null);
  let secret = $state<{ name: string; value: string } | null>(null);

  const workspaceOptions = $derived(consoleScope.workspaces.map((w) => ({ value: w.id, label: w.name })));
  const missing = $derived(
    !draft.name.trim() || (!editing.channel && !draft.url.trim()) ? m.notify_hint_required()
      : !draft.everyKind && draft.kinds.length === 0 ? m.notify_hint_kinds()
        : !draft.everyWorkspace && draft.workspaces.length === 0 && !draft.organisation ? m.notify_hint_scope()
          : null,
  );
  const addressHelp = $derived(
    draft.kind === 'slack' ? m.notify_url_help_slack() : draft.kind === 'mattermost' ? m.notify_url_help_mattermost() : m.notify_url_help_webhook(),
  );

  async function load() {
    try {
      list = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/notification-channels', { params: { query: { offset, limit } } }));
      loadError = '';
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : String(e);
    }
    loading = false;
  }
  onMount(load);

  function open(c: NotificationChannel | null) {
    draft = c
      ? {
          name: c.name,
          kind: c.kind,
          url: '',
          severity: String(c.min_severity),
          everyKind: !c.notification_kinds,
          kinds: c.notification_kinds ?? [],
          everyWorkspace: !c.workspace_ids,
          workspaces: c.workspace_ids ?? [],
          organisation: c.organisation_wide,
          enabled: c.enabled,
        }
      : blank();
    editing = { open: true, channel: c };
    formError = null;
    form.markClean();
  }

  async function close() {
    if (!(await form.confirmDiscard())) return;
    editing.open = false;
  }

  async function save() {
    const url = draft.url.trim();
    const body = {
      name: draft.name,
      notification_kinds: draft.everyKind ? null : draft.kinds,
      min_severity: Number(draft.severity),
      workspace_ids: draft.everyWorkspace ? null : draft.workspaces,
      organisation_wide: draft.everyWorkspace || draft.organisation,
      enabled: draft.enabled,
    };
    saving = true;
    formError = null;
    const { data, error } = editing.channel
      ? await adminApi.PATCH('/api/v1/admin/notification-channels/{id}', { params: { path: { id: editing.channel.id } }, body: { ...body, secret_url: url || undefined } })
      : await adminApi.POST('/api/v1/admin/notification-channels', { body: { ...body, kind: draft.kind, secret_url: url } });
    saving = false;
    if (error || !data) {
      formError = extractError(error);
      return;
    }
    form.markClean();
    editing.open = false;
    toast.success(m.notify_saved());
    if (data.signing_secret) secret = { name: data.name, value: data.signing_secret };
    await load();
  }

  async function test(c: NotificationChannel) {
    testing = c.id;
    const { error } = await adminApi.POST('/api/v1/admin/notification-channels/{id}/actions/test', { params: { path: { id: c.id } } });
    testing = null;
    if (error) toast.error(m.notify_test_failed({ name: c.name }), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
    else toast.success(m.notify_test_sent({ name: c.name }));
    await load();
  }

  async function confirmed() {
    const asked = confirming;
    confirming = null;
    if (!asked) return;
    const params = { path: { id: asked.channel.id } };
    if (asked.what === 'delete') {
      const { error } = await adminApi.DELETE('/api/v1/admin/notification-channels/{id}', { params });
      if (error) toast.error(m.common_delete_failed(), { body: extractError(error) });
      else toast.success(m.notify_deleted({ name: asked.channel.name }));
    } else {
      const { data, error } = await adminApi.POST('/api/v1/admin/notification-channels/{id}/actions/rotate-secret', { params });
      if (error) toast.error(m.notify_secret_failed(), { body: extractError(error) });
      else if (data?.signing_secret) secret = { name: data.name, value: data.signing_secret };
    }
    await load();
  }
</script>

<div class="space-y-4">
  <div class="flex items-start justify-between gap-4">
    <div>
      <h3 class="text-lg font-semibold text-(--text-primary)">{m.notify_title()}</h3>
      <p class="text-sm text-(--text-secondary) mt-1">{m.notify_intro()}</p>
    </div>
    <button onclick={() => open(null)} class="btn-primary shrink-0">{m.notify_add_plus()}</button>
  </div>

  <ListCard
    {loading}
    error={loadError}
    errorTitle={m.notify_load_failed()}
    onretry={load}
    empty={list.length === 0}
    emptyTitle={m.notify_empty()}
    emptyBody={m.notify_empty_body()}
    label={m.notify_title()}
  >
    {#each list as c (c.id)}
      <ListRow name={c.name} onopen={() => open(c)} off={!c.enabled} testid="notification-channel-row">
        {#snippet badges()}
          <TagBadge>{CHANNEL_KINDS[c.kind]()}</TagBadge>
          {#if !c.enabled}<StatusChip label={m.common_off()} icon="blocked" tone="neutral" status="disabled" />{/if}
        {/snippet}
        {#snippet about()}
          <p class="mt-0.5 truncate text-xs text-(--text-secondary)"><span class="font-mono">{c.url_host}</span> · {channelScope(c)}</p>
          {#if c.last_error}
            <p class="mt-0.5 text-xs text-(--error-text)">{c.last_error} ({formatTimeAgo(c.last_error_at)})</p>
          {:else if c.last_success_at}
            <p class="mt-0.5 text-xs text-(--text-secondary)">{m.notify_last_sent({ when: formatTimeAgo(c.last_success_at) })}</p>
          {/if}
        {/snippet}
        {#snippet actions()}
          <RowMenu name={c.name} busy={testing === c.id ? m.notify_testing() : undefined} actions={[
            { label: m.notify_send_test(), run: () => void test(c), disabled: testing !== null },
            { label: m.common_edit(), run: () => open(c) },
            c.kind === 'webhook' && { label: m.notify_new_secret(), run: () => (confirming = { what: 'secret', channel: c }) },
            { label: m.common_delete(), run: () => (confirming = { what: 'delete', channel: c }), danger: true },
          ]} />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</div>

<FormModal
  open={editing.open}
  title={editing.channel ? m.notify_edit() : m.notify_add()}
  {form}
  {saving}
  error={formError}
  saveLabel={editing.channel ? m.common_save() : m.common_add()}
  saveDisabled={missing !== null}
  saveDisabledHint={missing ?? undefined}
  onclose={close}
  onsave={save}
>
  <div class="space-y-4">
    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
      <FormField label={m.common_name()} for="notify-name">
        <TextInput id="notify-name" bind:value={draft.name} oninput={form.markDirty} placeholder={m.notify_name_example()} />
      </FormField>
      <FormField label={m.common_type()} for="notify-kind">
        <SelectInput id="notify-kind" bind:value={draft.kind} disabled={!!editing.channel} onchange={form.markDirty}>
          {#each Object.entries(CHANNEL_KINDS) as [value, label] (value)}<option {value}>{label()}</option>{/each}
        </SelectInput>
      </FormField>
    </div>
    <FormField label={m.common_address()} for="notify-url" help={editing.channel ? m.notify_url_kept({ host: editing.channel.url_host }) : addressHelp}>
      <TextInput id="notify-url" bind:value={draft.url} oninput={form.markDirty} type="password" mono placeholder="https://" />
    </FormField>
    <FormField label={m.notify_severity()} for="notify-severity">
      <SelectInput id="notify-severity" bind:value={draft.severity} onchange={form.markDirty}>
        <option value="0">{m.notify_from_info()}</option>
        <option value="1">{m.notify_from_warning()}</option>
        <option value="2">{m.notify_from_critical()}</option>
      </SelectInput>
    </FormField>
    <div>
      <ToggleSetting label={m.notify_every_kind()} bind:value={draft.everyKind} onValueChange={form.markDirty} />
      {#if !draft.everyKind}
        <ChipMultiSelect options={kindOptions()} bind:selected={() => draft.kinds, (v) => { draft.kinds = v; form.markDirty(); }} />
      {/if}
    </div>
    <div>
      <ToggleSetting label={m.notify_every_workspace()} bind:value={draft.everyWorkspace} onValueChange={form.markDirty} />
      {#if !draft.everyWorkspace}
        <ChipMultiSelect options={workspaceOptions} bind:selected={() => draft.workspaces, (v) => { draft.workspaces = v; form.markDirty(); }} />
        <div class="mt-3">
          <ToggleSetting label={m.notify_organisation()} description={m.notify_organisation_help()} bind:value={draft.organisation} onValueChange={form.markDirty} />
        </div>
      {/if}
    </div>
    <ToggleSetting label={m.common_on()} description={m.notify_on_help()} bind:value={draft.enabled} onValueChange={form.markDirty} />
  </div>
</FormModal>

<ConfirmDialog
  open={confirming !== null}
  title={confirming?.what === 'secret' ? m.notify_new_secret() : m.notify_delete()}
  message={confirming?.what === 'secret' ? m.notify_new_secret_body({ name: confirming.channel.name }) : confirming ? m.notify_delete_body({ name: confirming.channel.name }) : ''}
  confirmLabel={confirming?.what === 'secret' ? m.notify_new_secret_confirm() : m.common_delete()}
  destructive
  onconfirm={confirmed}
  oncancel={() => (confirming = null)}
/>

<Modal open={secret !== null} title={m.notify_secret_title({ name: secret?.name ?? '' })} onclose={() => (secret = null)}>
  <p class="text-sm text-(--text-secondary) mb-3">{m.notify_secret_body()}</p>
  <div class="flex items-center gap-2 rounded-lg border border-(--border) bg-(--bg-primary) px-3 py-2">
    <code class="min-w-0 flex-1 break-all text-xs text-(--text-primary)" data-testid="notification-signing-secret">{secret?.value}</code>
    <CopyButton text={secret?.value ?? ''} />
  </div>
</Modal>
