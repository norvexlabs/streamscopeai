<script lang="ts">
  /**
   * Portal — ask an administrator for one thing: what kind, then which one. It
   * is picked from what the workspace does not have where the gateway names
   * that; otherwise it is typed, and the form never says whether it exists.
   */
  import { untrack } from 'svelte';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { itemText, LIMIT_NAMES, type LimitMetric } from '#lib/portalAccess.js';
  import { ANOTHER, ASK_COMMAND, askedOf, nameOf, needsReason, type AskChoice, type AskKind } from '#lib/portalAsk.js';
  import { toast } from '#lib/toast.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Access = components['schemas']['PortalAccess'];

  let { ask, workspaceId, onclose, onsent }: {
    /** What the form opens on, and which one of that kind; `null`: closed. */
    ask: { kind: AskChoice; name?: string } | null;
    workspaceId: string;
    onclose: () => void;
    onsent?: () => void;
  } = $props();

  const KINDS: Record<AskChoice, () => string> = {
    model: m.portal_ask_kind_model,
    mcp_server: m.portal_ask_kind_mcp_server,
    client: m.portal_ask_kind_client,
    skill: m.portal_ask_kind_skill,
    local_server: m.portal_ask_kind_local_server,
    network: m.portal_ask_kind_network,
    limit: m.portal_ask_kind_limit,
    automation_key: m.portal_ask_kind_automation_key,
  };
  const CHOICES = Object.keys(KINDS) as AskChoice[];
  const NAMES: Record<Exclude<AskKind, 'limit'>, { label: () => string; help?: () => string }> = {
    model: { label: m.portal_ask_name_model, help: m.portal_ask_name_help },
    mcp_server: { label: m.portal_ask_name_mcp_server, help: m.portal_ask_name_help },
    client: { label: m.portal_ask_name_client, help: m.portal_ask_name_help },
    network: { label: m.portal_ask_name_network, help: m.portal_ask_name_network_help },
    automation_key: { label: m.portal_ask_name_automation_key },
  };
  const METRICS = Object.keys(LIMIT_NAMES) as LimitMetric[];

  const LISTED = { model: 'models', mcp_server: 'mcp_servers', client: 'clients' } as const;

  const form = useDirtyForm();
  let kind = $state<AskChoice>('model');
  let access = $state<Access | null>(null);
  let reading = $state(false);
  let picked = $state('');
  let name = $state('');
  let metric = $state<LimitMetric>('requests_per_minute');
  let amount = $state<number | undefined>();
  let days = $state<number | undefined>(90);
  let reason = $state('');
  let saving = $state(false);
  let error = $state<string | null>(null);

  function clear() {
    name = '';
    picked = '';
    metric = 'requests_per_minute';
    amount = undefined;
    days = 90;
    error = null;
  }

  $effect(() => {
    const opened = ask;
    const ws = workspaceId;
    untrack(() => {
      kind = opened?.kind ?? 'model';
      clear();
      reason = '';
      form.markClean();
      if (opened) void read(ws, opened.name);
    });
  });

  // What can be picked, read at each opening. Where it cannot be read, the
  // name is typed.
  let reads = 0;
  async function read(ws: string, wanted?: string) {
    const mine = ++reads;
    access = null;
    reading = true;
    const { data } = await portalApi.GET('/api/v1/portal/access', { params: { query: { workspace_id: ws } } });
    if (mine !== reads) return;
    reading = false;
    access = data ?? null;
    const at = wanted === undefined ? -1 : list.findIndex((item) => item.name === wanted);
    if (at >= 0) picked = String(at);
  }

  const listed = $derived(kind === 'model' || kind === 'mcp_server' || kind === 'client' ? LISTED[kind] : null);
  const list = $derived((listed && access?.[listed].missing) || []);
  const command = $derived(ASK_COMMAND[kind]);
  const askKind = $derived(kind === 'skill' || kind === 'local_server' ? null : kind);
  const content = $derived(ask && askKind ? askedOf(askKind, { name: nameOf(list, picked, name), metric, amount, days, reason }) : null);

  function nameHelp(of: Exclude<AskKind, 'limit'>): string | undefined {
    if (!listed || !access || list.length > 0) return NAMES[of].help?.();
    return access.names_shown ? m.portal_ask_name_all_had() : m.portal_ask_name_hidden();
  }

  async function send() {
    if (!content) return;
    saving = true;
    error = null;
    const { error: err } = await portalApi.POST('/api/v1/portal/access-requests', {
      body: { workspace_id: workspaceId, content, reason: reason.trim() },
    });
    saving = false;
    if (err) {
      error = err.error?.code === 'access_request_exists' ? m.portal_ask_err_open() : extractError(err, m.portal_ask_err());
      return;
    }
    toast.success(m.portal_ask_sent());
    form.markClean();
    onclose();
    onsent?.();
  }
</script>

<FormModal
  open={ask !== null}
  title={m.portal_ask_title()}
  {form}
  {saving}
  {error}
  saveLabel={m.portal_ask_send()}
  saveDisabled={content === null}
  saveDisabledHint={command ? m.portal_ask_in_terminal() : m.portal_ask_fill()}
  {onclose}
  onsave={send}
>
  {#if ask}
    <div class="space-y-4">
      <FormField label={m.portal_ask_what()} for="ask-kind">
        <SelectInput id="ask-kind" bind:value={kind} onchange={clear}>
          {#each CHOICES as one (one)}<option value={one}>{KINDS[one]()}</option>{/each}
        </SelectInput>
      </FormField>
      {#if command}
        <p class="text-sm text-(--text-primary)" data-testid="ask-command">
          {kind === 'skill' ? m.portal_ask_skill_how() : m.portal_ask_local_server_how()}
          <code class="block mt-2 font-mono text-xs">{command}</code>
        </p>
      {:else if askKind}
        {#if askKind === 'limit'}
          <FormField label={m.portal_ask_limit()} for="ask-limit">
            <SelectInput id="ask-limit" bind:value={metric} onchange={form.markDirty}>
              {#each METRICS as one (one)}<option value={one}>{LIMIT_NAMES[one](accountingCurrency())}</option>{/each}
            </SelectInput>
          </FormField>
          <FormField label={m.portal_ask_amount()} for="ask-amount">
            <NumberInput id="ask-amount" bind:value={amount} oninput={form.markDirty} min="0" step="any" />
          </FormField>
        {:else if listed && reading}
          <Skeleton variant="row" />
        {:else}
          {#if list.length > 0}
            <FormField label={m.portal_ask_which()} for="ask-pick">
              <SelectInput id="ask-pick" bind:value={picked} onchange={form.markDirty}>
                <option value="" disabled>{m.portal_ask_choose()}</option>
                <!-- By position: two servers, or two clients, can have one name. -->
                {#each list as item, i (i)}<option value={String(i)}>{itemText(item)}</option>{/each}
                <option value={ANOTHER}>{m.portal_ask_another()}</option>
              </SelectInput>
            </FormField>
          {/if}
          {#if list.length === 0 || picked === ANOTHER}
            <FormField label={NAMES[askKind].label()} for="ask-name" help={nameHelp(askKind)}>
              <TextInput id="ask-name" bind:value={name} oninput={form.markDirty} maxlength={askKind === 'automation_key' ? 100 : 200} />
            </FormField>
          {/if}
          {#if askKind === 'automation_key'}
            <FormField label={m.portal_ask_days()} for="ask-days" help={m.portal_ask_days_help()}>
              <NumberInput id="ask-days" bind:value={days} oninput={form.markDirty} min="1" max="365" />
            </FormField>
          {/if}
        {/if}
        <FormField label={needsReason(askKind) ? m.portal_ask_reason() : m.portal_ask_reason_optional()} for="ask-reason" help={m.portal_ask_reason_help()}>
          <TextInput id="ask-reason" bind:value={reason} oninput={form.markDirty} maxlength={500} />
        </FormField>
      {/if}
    </div>
  {/if}
</FormModal>
