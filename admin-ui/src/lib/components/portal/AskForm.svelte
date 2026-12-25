<script lang="ts">
  /**
   * Portal — ask an administrator for one thing. The gateway takes any name,
   * so the form never says whether it exists.
   */
  import { untrack } from 'svelte';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { LIMIT_NAMES, type LimitMetric } from '#lib/portalAccess.js';
  import { askedOf, needsReason, type AskKind } from '#lib/portalAsk.js';
  import { toast } from '#lib/toast.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  let { ask, workspaceId, onclose }: {
    /** What the form asks for; `null`: closed. */
    ask: { kind: AskKind; name?: string } | null;
    workspaceId: string;
    onclose: () => void;
  } = $props();

  const TITLES: Record<AskKind, () => string> = {
    model: m.portal_ask_title_model,
    mcp_server: m.portal_ask_title_mcp_server,
    client: m.portal_ask_title_client,
    network: m.portal_ask_title_network,
    limit: m.portal_ask_title_limit,
    automation_key: m.portal_ask_title_automation_key,
  };
  const NAMES: Record<Exclude<AskKind, 'limit'>, { label: () => string; help?: () => string }> = {
    model: { label: m.portal_ask_name_model, help: m.portal_ask_name_help },
    mcp_server: { label: m.portal_ask_name_mcp_server, help: m.portal_ask_name_help },
    client: { label: m.portal_ask_name_client, help: m.portal_ask_name_help },
    network: { label: m.portal_ask_name_network, help: m.portal_ask_name_network_help },
    automation_key: { label: m.portal_ask_name_automation_key },
  };
  const METRICS = Object.keys(LIMIT_NAMES) as LimitMetric[];

  const form = useDirtyForm();
  let name = $state('');
  let metric = $state<LimitMetric>('requests_per_minute');
  let amount = $state<number | undefined>();
  let days = $state<number | undefined>(90);
  let reason = $state('');
  let saving = $state(false);
  let error = $state<string | null>(null);

  $effect(() => {
    const opened = ask;
    untrack(() => {
      name = opened?.name ?? '';
      metric = 'requests_per_minute';
      amount = undefined;
      days = 90;
      reason = '';
      error = null;
      form.markClean();
    });
  });

  const content = $derived(ask ? askedOf(ask.kind, { name, metric, amount, days, reason }) : null);

  async function send() {
    if (!content) return;
    saving = true;
    error = null;
    const { error: err } = await portalApi.POST('/api/v1/portal/access-requests', {
      body: { workspace_id: workspaceId, content, reason: reason.trim() },
    });
    saving = false;
    if (err) {
      error = extractError(err, m.portal_ask_err());
      return;
    }
    toast.success(m.portal_ask_sent());
    form.markClean();
    onclose();
  }
</script>

<FormModal
  open={ask !== null}
  title={ask ? TITLES[ask.kind]() : ''}
  {form}
  {saving}
  {error}
  saveLabel={m.portal_ask_send()}
  saveDisabled={content === null}
  saveDisabledHint={m.portal_ask_fill()}
  {onclose}
  onsave={send}
>
  {#if ask}
    <div class="space-y-4">
      {#if ask.kind === 'limit'}
        <FormField label={m.portal_ask_limit()} for="ask-limit">
          <SelectInput id="ask-limit" bind:value={metric} onchange={form.markDirty}>
            {#each METRICS as one (one)}<option value={one}>{LIMIT_NAMES[one](accountingCurrency())}</option>{/each}
          </SelectInput>
        </FormField>
        <FormField label={m.portal_ask_amount()} for="ask-amount">
          <NumberInput id="ask-amount" bind:value={amount} oninput={form.markDirty} min="0" step="any" />
        </FormField>
      {:else}
        {const field = $derived(NAMES[ask.kind])}
        <FormField label={field.label()} for="ask-name" help={field.help?.()}>
          <TextInput id="ask-name" bind:value={name} oninput={form.markDirty} maxlength={ask.kind === 'automation_key' ? 100 : 200} />
        </FormField>
        {#if ask.kind === 'automation_key'}
          <FormField label={m.portal_ask_days()} for="ask-days" help={m.portal_ask_days_help()}>
            <NumberInput id="ask-days" bind:value={days} oninput={form.markDirty} min="1" max="365" />
          </FormField>
        {/if}
      {/if}
      <FormField label={needsReason(ask.kind) ? m.portal_ask_reason() : m.portal_ask_reason_optional()} for="ask-reason" help={m.portal_ask_reason_help()}>
        <TextInput id="ask-reason" bind:value={reason} oninput={form.markDirty} maxlength={500} />
      </FormField>
    </div>
  {/if}
</FormModal>
