<script lang="ts">
  // Adding an upstream server, one decision at a time: who serves the models,
  // where the gateway reaches them, and whether it discovers what they are.
  //
  // Creating is a different job from editing — it picks a provider and proves a
  // credential reaches it — so it is a guided flow and not the settings form.
  // The create itself carries the reachability check, so the last step IS the
  // test: an address that does not answer, or a credential the provider
  // refuses, sends the operator back to Connection with the reason, and
  // "Create anyway" is the deliberate override.
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, isOverridableUpstreamError } from '#lib/api-helpers.js';
  import { providerSeeds } from '#lib/provider-seeds.js';
  import { DECISION_FORMAT, UPSTREAM_FORMATS, UPSTREAM_TRANSPORTS } from '#lib/constants.js';
  import { PROVIDER_DEFAULTS } from '#lib/generated/providers.js';
  import {
    applyProvider,
    applyTransport,
    canModelSync,
    providerPublishesModelList,
    seedFor,
    transportOwnsUrl,
    transportPassThroughOnly,
    urlRequired,
    type ProviderSeeds,
    type ServerForm,
  } from '#lib/server-form.js';
  import { forServers, proposedForServer } from '#lib/firstAccess.js';
  import { consoleScope } from '#lib/scope.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import ChipMultiSelect from '#lib/components/forms/ChipMultiSelect.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { isSecretReference } from '#lib/secretReference.js';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Spinner from '#lib/components/Spinner.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import TransportHelp from './TransportHelp.svelte';
  import UpstreamWriteError from './UpstreamWriteError.svelte';

  let {
    open,
    onclose,
    oncreated,
  }: {
    open: boolean;
    onclose: () => void;
    /** The new server's id — the caller navigates to it. */
    oncreated: (serverId: string) => void;
  } = $props();

  const STEPS = ['provider', 'connection', 'discovery'] as const;
  type Step = (typeof STEPS)[number];
  const STEP_TITLE: Record<Step, string> = {
    provider: m.common_provider(),
    connection: m.llm_wizard_step_connection(),
    discovery: m.llm_wizard_step_discovery(),
  };

  let step = $state<Step>('provider');
  let form = $state<ServerForm>(blank());
  let authMode = $state<'managed' | 'byok'>('managed');
  let autoSync = $state(true);
  /** Who can use it, once changed; `null` while it is what the form proposes. */
  let picked = $state<string[] | null>(null);
  let creating = $state(false);
  let error = $state('');
  let errorCode = $state<string | null>(null);
  // The wizard owns its own catalog rather than taking one as a prop: it seeds
  // every default from it, so a half-arrived catalog is not a state it can be
  // in. The fetch is cached process-wide, so only the first open ever waits.
  let seeds = $state<ProviderSeeds>({});
  let ready = $state(false);
  // A step taken is not lost by a stray Escape: closing asks once something was typed.
  const guard = useDirtyForm();

  function blank(): ServerForm {
    return {
      name: '',
      provider: 'openai',
      api_key: '',
      expires_on: '',
      upstream_url: '',
      upstream_api_format: 'chat_completions',
      chat_endpoint_path: '',
      transport: 'default',
    };
  }

  // Each opening starts over; a half-filled server from a cancelled attempt is
  // never what the next one wants. Plain `let`s, not `$state`: the effect
  // writes them, and reactive flags would make it depend on its own writes.
  let wasOpen = false;
  let openGen = 0;
  $effect(() => {
    if (open && !wasOpen) {
      step = 'provider';
      authMode = 'managed';
      autoSync = true;
      picked = null;
      creating = false;
      guard.markClean();
      error = '';
      errorCode = null;
      ready = false;
      form = blank();
      // Seed only once the catalog is in hand, so no field is ever filled from
      // the build's compiled copy while the served one is on its way. A reopen
      // during the fetch discards the older answer.
      const gen = ++openGen;
      void providerSeeds().then((catalog) => {
        if (gen !== openGen) return;
        seeds = catalog;
        form = applyProvider(blank(), 'openai', catalog);
        ready = true;
      });
    }
    if (!open) guard.markClean();
    wasOpen = open;
  });

  const byok = $derived(authMode === 'byok');
  const seed = $derived(seedFor(form.provider, seeds));
  const needsUrl = $derived(urlRequired(form, seeds, byok));
  const ownsUrl = $derived(transportOwnsUrl(form.transport));
  const isEntra = $derived(form.transport === 'azure_openai_entra');
  // Whether a model list can be read at all. One question: the create-time
  // first sync, an explicit "Sync now" and the periodic worker all depend on
  // the same two facts, so the toggle promises exactly what it delivers.
  const discoverable = $derived(!byok && canModelSync(form));
  // Access is given to a provider, and only these two make one now.
  const hasProvider = $derived(byok || (discoverable && autoSync));
  const users = $derived(
    picked ?? proposedForServer(consoleScope.workspaces, { byok, decision: form.upstream_api_format === DECISION_FORMAT }),
  );
  const providerLabel = $derived(
    PROVIDER_DEFAULTS.find((p) => p.value === form.provider)?.label ?? form.provider,
  );
  const formatLabel = $derived(
    UPSTREAM_FORMATS.find((f) => f.value === form.upstream_api_format)?.label ?? form.upstream_api_format,
  );

  const stepIndex = $derived(STEPS.indexOf(step));
  const canAdvance = $derived(
    !ready
      ? false
      : step === 'provider'
      ? form.name.trim() !== ''
      : step === 'connection'
        ? !needsUrl || form.upstream_url.trim() !== ''
        : true,
  );

  function pickProvider(next: string) {
    form = applyProvider(form, next, seeds);
  }

  function pickTransport(next: string) {
    form = applyTransport(form, next, seeds);
  }

  async function cancel() {
    if (await guard.confirmDiscard()) onclose();
  }

  function back() {
    error = '';
    errorCode = null;
    if (stepIndex > 0) step = STEPS[stepIndex - 1];
  }

  function next() {
    error = '';
    errorCode = null;
    if (stepIndex < STEPS.length - 1) step = STEPS[stepIndex + 1];
  }

  async function create(opts: { force?: boolean } = {}) {
    creating = true;
    error = '';
    errorCode = null;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/servers', {
      body: {
        name: form.name.trim(),
        provider: form.provider,
        upstream_url: form.upstream_url.trim() || undefined,
        upstream_api_format: form.upstream_api_format,
        chat_endpoint_path: form.chat_endpoint_path.trim() || undefined,
        transport: form.transport,
        api_key: form.api_key || undefined,
        auto_sync_enabled: autoSync,
        byok,
        workspace_ids: hasProvider ? users : [],
        force: opts.force || undefined,
      },
    });
    creating = false;
    if (err || !data) {
      error = extractError(err, m.llm_wizard_create_failed());
      errorCode = extractErrorCode(err);
      // A check the upstream failed — nothing answered, or it refused the key
      // — is a Connection problem. Show it there, beside the two fields that
      // can fix it.
      if (isOverridableUpstreamError(errorCode)) step = 'connection';
      return;
    }
    guard.markClean();
    oncreated(data.id);
  }
</script>

<Modal {open} title={m.llm_wizard_title()} {onclose} onCloseRequest={guard.confirmDiscard} maxWidth="max-w-xl">
  <div oninput={guard.markDirty} onchange={guard.markDirty}>
  <ol class="flex items-center gap-2 mb-5 text-xs">
    {#each STEPS as s, i (s)}
      <li class="flex items-center gap-2">
        <span
          class="inline-flex items-center justify-center w-5 h-5 rounded-full text-xs font-semibold {i <= stepIndex
            ? 'bg-(--accent) text-(--accent-fg)'
            : 'bg-(--bg-elevated) text-(--text-secondary) border border-(--border)'}"
        >{i + 1}</span>
        <span class={i === stepIndex ? 'font-medium text-(--text-primary)' : 'text-(--text-secondary)'}>{STEP_TITLE[s]}</span>
        {#if i < STEPS.length - 1}
          <span class="w-6 h-px bg-(--border)"></span>
        {/if}
      </li>
    {/each}
  </ol>

  {#if !ready}
    <!-- Nothing is offered before the catalog lands: every default on every
         step comes from it, and a field filled in the meantime would either be
         seeded from the build's stale copy or wiped when the real one arrives. -->
    <Skeleton height="3.5rem" />
  {:else if step === 'provider'}
    <div class="space-y-4">
      <FormField label={m.common_name()} for="wiz-name" help={m.llm_wizard_name_help()}>
        <TextInput id="wiz-name" bind:value={form.name} placeholder={m.llm_wizard_name_placeholder()} />
      </FormField>
      <FormField label={m.common_provider()} for="wiz-provider">
        <SelectInput id="wiz-provider" value={form.provider} onchange={(e) => pickProvider((e.currentTarget as HTMLSelectElement).value)}>
          {#each PROVIDER_DEFAULTS as p (p.value)}<option value={p.value}>{p.label}</option>{/each}
        </SelectInput>
      </FormField>
      <div class="flex items-start gap-2 px-3 py-2 rounded-lg border border-(--border) bg-(--bg-primary)/50 text-xs text-(--text-secondary)">
        <ProviderIcon name={form.provider} size="lg" className="mt-0.5 shrink-0" />
        <span>
          <RichText text={m.llm_wizard_speaks({ provider: providerLabel, protocol: formatLabel })} strongClass="font-normal text-(--text-primary)" />
          {#if seed.url}
            <RichText text={m.llm_wizard_starts_from({ url: seed.url })} codeClass="font-mono text-(--text-primary)" />
          {:else}
            {m.llm_wizard_no_address()}
          {/if}
        </span>
      </div>
      <FormField label={m.llm_wizard_authentication()}>
        <SegmentedControl
          label={m.llm_wizard_authentication()}
          options={[
            { value: 'managed', label: m.llm_wizard_auth_managed() },
            { value: 'byok', label: m.llm_wizard_auth_byok() },
          ]}
          bind:value={authMode}
          onchange={(next) => {
            guard.markDirty();
            // A pass-through stores no key.
            if (next === 'byok') form.api_key = '';
          }}
        />
        {#if byok}
          <p class="mt-1.5 text-xs text-(--text-secondary)">
            {m.llm_wizard_byok_help()}
          </p>
        {/if}
      </FormField>
    </div>
  {:else if step === 'connection'}
    <div class="space-y-4">
      <FormField
        label={m.llm_wizard_first_endpoint()}
        for="wiz-url"
        help={m.llm_wizard_first_endpoint_help()}
      >
        <TextInput
          id="wiz-url"
          bind:value={form.upstream_url}
          placeholder={needsUrl ? m.llm_wizard_url_placeholder() : seed.url}
          mono
        />
      </FormField>
      {#if !byok}
        <FormField label={isEntra ? m.llm_wizard_entra_credential() : m.common_api_key()} for="wiz-key">
          <TextInput
            id="wiz-key"
            bind:value={form.api_key}
            type="password"
            placeholder={isEntra ? '{"tenant_id":"…","client_id":"…","client_secret":"…"}' : m.llm_wizard_key_placeholder()}
          />
          <SecretReferenceNote typed={form.api_key} />
        </FormField>
      {:else}
        <div class="flex items-center gap-2 text-xs text-(--text-secondary)">
          <ByokBadge title={m.llm_wizard_byok_badge()} />
          {m.llm_wizard_no_credential()}
        </div>
      {/if}
      <FormField label={m.common_transport()} for="wiz-transport">
        <SelectInput id="wiz-transport" value={form.transport} onchange={(e) => pickTransport((e.currentTarget as HTMLSelectElement).value)}>
          {#each UPSTREAM_TRANSPORTS as t (t.value)}<option value={t.value} disabled={!byok && transportPassThroughOnly(t.value)}>{t.label}</option>{/each}
        </SelectInput>
        <TransportHelp transport={form.transport} />
      </FormField>
      <FormField label={m.llm_wizard_protocol()} for="wiz-format" help={form.upstream_api_format === DECISION_FORMAT ? m.llm_wizard_protocol_decision_help() : m.llm_wizard_protocol_help()}>
        <SelectInput id="wiz-format" bind:value={form.upstream_api_format}>
          {#each UPSTREAM_FORMATS as f (f.value)}<option value={f.value}>{f.label}</option>{/each}
        </SelectInput>
      </FormField>
      {#if !ownsUrl && form.upstream_api_format !== DECISION_FORMAT}
        <FormField
          label={m.llm_wizard_chat_path()}
          for="wiz-path"
          help={m.llm_wizard_chat_path_help()}
        >
          <TextInput id="wiz-path" bind:value={form.chat_endpoint_path} placeholder="/v1/chat/completions" mono />
        </FormField>
      {/if}
    </div>
  {:else}
    <div class="space-y-4">
      {#if byok}
        <Callout severity="info" title={m.llm_wizard_byok_no_discovery()}>
          {m.llm_wizard_byok_no_discovery_text()}
        </Callout>
      {:else if !discoverable}
        <Callout severity="info" title={m.llm_wizard_no_list()}>
          {#if !providerPublishesModelList(form.provider)}
            {m.llm_wizard_no_list_provider({ provider: providerLabel })}
          {:else}
            {m.llm_wizard_no_list_transport({ transport: UPSTREAM_TRANSPORTS.find((t) => t.value === form.transport)?.label ?? form.transport })}
          {/if}
          {m.llm_wizard_add_by_name()}
        </Callout>
      {:else}
        <ToggleSetting label={m.llm_wizard_discover()} description={m.llm_wizard_discover_help()} bind:value={autoSync} />
      {/if}

      {#if hasProvider}
        <FormField label={m.llm_wizard_users()} help={users.length === 0 ? m.llm_wizard_users_none() : byok ? m.llm_wizard_users_byok() : m.llm_wizard_users_help()}>
          <div data-testid="wizard-users">
            <ChipMultiSelect
              options={forServers(consoleScope.workspaces)}
              bind:selected={() => users, (next) => { picked = next; guard.markDirty(); }}
            />
          </div>
        </FormField>
      {:else}
        <p class="text-xs text-(--text-secondary)" data-testid="wizard-no-users">{m.llm_wizard_users_later()}</p>
      {/if}

      <dl class="rounded-lg border border-(--border) divide-y divide-(--border) text-sm" data-testid="wizard-summary">
        {#snippet row(label: string, value: string, mono: boolean)}
          <div class="flex items-baseline gap-3 px-3 py-2">
            <dt class="w-32 shrink-0 text-xs text-(--text-secondary)">{label}</dt>
            <dd class="text-(--text-primary) break-all {mono ? 'font-mono text-xs' : ''}">{value}</dd>
          </div>
        {/snippet}
        {@render row(m.common_name(), form.name.trim() || '--', false)}
        {@render row(m.common_provider(), `${providerLabel} · ${formatLabel}`, false)}
        {@render row(m.llm_wizard_first_endpoint(), form.upstream_url.trim() || seed.url || '--', true)}
        {@render row(m.common_transport(), UPSTREAM_TRANSPORTS.find((t) => t.value === form.transport)?.label ?? form.transport, false)}
        {@render row(m.llm_wizard_authentication(), byok ? m.llm_wizard_auth_byok_keyless() : isSecretReference(form.api_key) ? form.api_key.trim() : form.api_key ? m.llm_wizard_auth_managed() : m.llm_wizard_auth_managed_none(), isSecretReference(form.api_key))}
      </dl>
    </div>
  {/if}

  {#if error}
    <div class="mt-4">
      <UpstreamWriteError
        message={error}
        code={errorCode}
        retryLabel={m.llm_wizard_create_anyway()}
        busy={creating}
        onretry={() => create({ force: true })}
      />
    </div>
  {/if}

  </div>

  {#snippet footer()}
    <!-- Back on the left, forward on the right: the two directions a step can
         go, placed where a wizard puts them. -->
    <div class="flex items-center justify-between">
      <button
        type="button"
        onclick={stepIndex === 0 ? () => void cancel() : back}
        class="btn-secondary"
      >{stepIndex === 0 ? m.common_cancel() : m.llm_wizard_back()}</button>
      {#if step === 'discovery'}
        <button
          onclick={() => create()}
          disabled={creating || !form.name.trim()}
          data-testid="wizard-create"
          class="btn-primary inline-flex items-center gap-2"
        >
          {#if creating}<Spinner />{/if}
          {m.llm_wizard_create()}
        </button>
      {:else}
        <button
          onclick={next}
          disabled={!canAdvance}
          data-testid="wizard-next"
          class="btn-primary"
        >{m.llm_wizard_continue()}</button>
      {/if}
    </div>
  {/snippet}
</Modal>

<ConfirmDialog
  open={guard.confirmOpen}
  title={m.form_discard_title()}
  message={m.form_discard_body()}
  confirmLabel={m.form_discard()}
  cancelLabel={m.form_keep_editing()}
  destructive
  onconfirm={guard.acceptDiscard}
  oncancel={guard.rejectDiscard}
/>
