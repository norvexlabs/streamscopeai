<script lang="ts">
  import { untrack } from 'svelte';
  import { extractError } from '#lib/api-helpers.js';
  import KeyBudgetFields from '#lib/components/KeyBudgetFields.svelte';
  import RevealKeyContent from '#lib/components/RevealKeyContent.svelte';
  import ExpiryPicker from '#lib/components/forms/ExpiryPicker.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { readKeyBudget, type KeyBudget } from '#lib/keyBudget.js';
  import { resolveExpiry, type ExpiryChoice, type ExpiryProblem } from '#lib/keyExpiry.js';
  import { byokKeySnippet, gatewayKeySnippet } from '#lib/keySnippets.js';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import { m } from '#lib/paraglide/messages.js';

  /** Workspace the key can be bound to. The key carries the workspace
   *  forever; the workspace allowlist gates which providers / MCP servers
   *  the key reaches at request time. */
  interface WorkspaceOption {
    id: string;
    name: string;
  }

  /** A BYOK pass-through downstream a vk- key can bind to. */
  interface ByokProvider {
    id: string;
    name: string;
  }

  /** A priority class the key may be minted on. */
  interface QosClassOption {
    id: string;
    name: string;
  }

  interface Props {
    /** Workspaces the target user belongs to. The key is pinned to one. */
    workspaces: WorkspaceOption[];
    /** Pre-selected workspace (the portal's active workspace). Still
     *  overridable from the picker; auto-select wins only when unset. */
    defaultWorkspaceId?: string;
    /** When true, show the per-key budget controls. Admins and workspace
     *  managers may cap a key; self-service members may not. */
    allowBudget?: boolean;
    /** Resolver for the BYOK downstreams a vk- key may bind to, scoped to the
     *  SELECTED workspace (the binding is validated against that workspace, so
     *  offering the caller's whole union would let a non-granted provider 400).
     *  Re-invoked whenever the workspace changes. Absent = no BYOK picker. */
    loadByokProviders?: (workspaceId: string) => Promise<ByokProvider[]>;
    /** The tenant's priority classes, when the caller may choose one. Absent =
     *  no picker, and the key takes the class its minter's principal implies. */
    qosClasses?: QosClassOption[];
    /** What to know before a key is made in the selected workspace; empty for nothing. */
    warningFor?: (workspaceId: string) => string;
    onSubmit: (body: {
      name: string;
      workspace_id: string;
      forward_auth: boolean;
      expires_at?: string;
      budget?: KeyBudget;
      downstream_provider_id?: string;
      qos_class_id?: string;
    }) => Promise<{ id: string; key: string; name: string | null; proxy_base_url?: string | null }>;
    onDone: () => void;
  }

  let { workspaces, defaultWorkspaceId, allowBudget = false, loadByokProviders, qosClasses = [], warningFor, onSubmit, onDone }: Props = $props();

  let name = $state('');
  const uid = $props.id();
  let workspaceId = $state('');
  let forwardAuth = $state(false);
  /** BYOK downstreams granted to the selected workspace, resolved on change. */
  let byokProviders = $state<ByokProvider[]>([]);
  /** Chosen BYOK downstream binding (empty = unbound — MCP bring-your-own-token only). */
  let downstreamProviderId = $state('');
  /** Empty = inherit the workspace's own class. */
  let qosClassId = $state('');
  let dailyBudget = $state<number | null>(null);
  let monthlyBudget = $state<number | null>(null);
  let budgetMode = $state<'enforce' | 'alert_only'>('enforce');

  // Pre-select the active workspace when it's one the user belongs to, else
  // auto-select when the user belongs to exactly one workspace.
  $effect(() => {
    if (workspaceId) return;
    if (defaultWorkspaceId && workspaces.some((w) => w.id === defaultWorkspaceId)) {
      workspaceId = defaultWorkspaceId;
    } else if (workspaces.length === 1) {
      workspaceId = workspaces[0].id;
    }
  });

  // Resolve the BYOK downstreams granted to the SELECTED workspace so the picker
  // never offers a provider the backend would 400 on. Re-runs on workspace change
  // and drops a binding that the new workspace doesn't grant.
  let byokError = $state('');
  let byokReads = 0;
  async function readByokProviders(ws: string) {
    const read = ++byokReads;
    byokProviders = [];
    byokError = '';
    if (!ws || !loadByokProviders) return;
    try {
      const list = await loadByokProviders(ws);
      if (read !== byokReads) return;
      byokProviders = list;
      if (!list.some((p) => p.id === downstreamProviderId)) downstreamProviderId = '';
    } catch (e: unknown) {
      if (read !== byokReads) return;
      downstreamProviderId = '';
      byokError = extractError(e);
    }
  }
  $effect(() => {
    const ws = workspaceId;
    untrack(() => void readByokProviders(ws));
  });

  const warning = $derived(workspaceId ? (warningFor?.(workspaceId) ?? '') : '');

  let expiresAt = $state<ExpiryChoice>('never');
  let customExpiry = $state('');
  let creating = $state(false);
  let error = $state('');
  let newKeyValue = $state<string | null>(null);
  // Configured gateway origin for the BYOK connection URL; null when the
  // tenant has no `proxy_public_url` set (we then show a relative hint).
  let newKeyProxyBase = $state<string | null>(null);

  let expiryProblem = $state<ExpiryProblem | null>(null);

  async function handleCreate() {
    const expiry = resolveExpiry(expiresAt, customExpiry);
    expiryProblem = expiry.ok ? null : expiry.problem;
    const read = readKeyBudget(dailyBudget, monthlyBudget, budgetMode);
    if (!expiry.ok || (allowBudget && !read.ok)) return;
    creating = true;
    error = '';
    try {
      const result = await onSubmit({
        name: name.trim(),
        workspace_id: workspaceId,
        forward_auth: forwardAuth,
        expires_at: expiry.expiresAt,
        budget: allowBudget && read.ok ? read.budget : undefined,
        downstream_provider_id:
          forwardAuth && downstreamProviderId ? downstreamProviderId : undefined,
        qos_class_id: qosClassId || undefined,
      });
      newKeyValue = result.key;
      newKeyProxyBase = result.proxy_base_url ?? null;
    } catch (e: unknown) {
      error = e instanceof Error ? e.message : m.portal_comp_failed_create_key();
    } finally {
      creating = false;
    }
  }

  // BYOK keys (vk-) authenticate the /fwd/{key}/... mount where the client
  // supplies its own upstream credential.
  let isByokKey = $derived(newKeyValue?.startsWith('vk-') ?? false);
  // Connection URL for the BYOK mount. Prefer the tenant's configured gateway
  // origin; when unset, show a relative path (served on the gateway origin).
  let byokUrl = $derived(
    newKeyValue
      ? (newKeyProxyBase ? `${newKeyProxyBase}/fwd/${newKeyValue}` : `/fwd/${newKeyValue}`)
      : ''
  );
  let revealSnippet = $derived(
    newKeyValue
      ? (isByokKey ? byokKeySnippet(newKeyValue, newKeyProxyBase) : gatewayKeySnippet(newKeyValue, newKeyProxyBase))
      : ''
  );
</script>

{#if newKeyValue}
  <!-- Reveal-once mode — shared content, identical to RevealKeyModal. -->
  <RevealKeyContent
    keyValue={newKeyValue}
    snippet={revealSnippet}
    byokUrl={isByokKey ? byokUrl : ''}
    byokHint={isByokKey
      ? `${m.portal_comp_byok_hint()}${newKeyProxyBase ? '' : ` ${m.portal_comp_byok_hint_relative()}`}`
      : ''}
    onDone={onDone}
  />
{:else}
  <!-- Form mode -->
  {#snippet byokHelp()}<RichText text={m.portal_comp_byok_route_help({ route: '`/fwd/{key}/`' })} />{/snippet}
  <div class="space-y-4">
    <FormField label={m.portal_comp_key_name()} for="{uid}-name">
      <TextInput id="{uid}-name" bind:value={name} placeholder={m.portal_comp_key_name_required()} />
    </FormField>

    <FormField label={m.portal_comp_workspace()} for="{uid}-workspace" help={m.portal_comp_key_pinned_workspace()}>
      <SelectInput id="{uid}-workspace" bind:value={workspaceId}>
        <option value="" disabled>{m.portal_comp_select_workspace()}</option>
        {#each workspaces as w (w.id)}
          <option value={w.id}>{w.name}</option>
        {/each}
      </SelectInput>
    </FormField>

    <FormField label={m.portal_comp_key_type()} help={forwardAuth ? byokHelp : undefined}>
      <SegmentedControl
        bind:value={() => (forwardAuth ? 'vk' : 'sk'), (kind) => (forwardAuth = kind === 'vk')}
        label={m.portal_comp_key_type()}
        options={[
          { value: 'sk', label: m.portal_comp_standard_sk() },
          { value: 'vk', label: m.portal_comp_byok_vk() },
        ]}
      />
    </FormField>

    {#if forwardAuth && byokError}
      <ReadFailure title={m.key_form_byok_unread()} error={byokError} onretry={() => void readByokProviders(workspaceId)} />
    {:else if forwardAuth && byokProviders.length > 0}
      <FormField label={m.portal_comp_byok_provider_label()} for="{uid}-byok" help={m.portal_comp_byok_provider_help()}>
        <SelectInput id="{uid}-byok" bind:value={downstreamProviderId}>
          <option value="">{m.portal_comp_byok_provider_none()}</option>
          {#each byokProviders as p (p.id)}
            <option value={p.id}>{p.name}</option>
          {/each}
        </SelectInput>
      </FormField>
    {/if}

    {#if qosClasses.length > 0}
      <FormField label={m.portal_comp_qos_class_label()} for="{uid}-class" help={m.portal_comp_qos_class_help()}>
        <SelectInput id="{uid}-class" bind:value={qosClassId}>
          <option value="">{m.portal_comp_qos_class_inherit()}</option>
          {#each qosClasses as c (c.id)}
            <option value={c.id}>{c.name}</option>
          {/each}
        </SelectInput>
      </FormField>
    {/if}

    <ExpiryPicker bind:value={expiresAt} bind:customValue={customExpiry} problem={expiryProblem} />

    {#if allowBudget}
      <KeyBudgetFields bind:daily={dailyBudget} bind:monthly={monthlyBudget} bind:mode={budgetMode} />
    {/if}

    <FormError message={warning} severity="warning" data-testid="create-warning" />
    {#if error}
      <div data-testid="create-error"><FormError message={error} /></div>
    {/if}

    <div class="flex items-center justify-end gap-2">
      <button type="button" onclick={onDone} class="btn-secondary">{m.portal_comp_cancel()}</button>
      <button type="button" onclick={handleCreate} disabled={creating || !name.trim() || !workspaceId} class="btn-primary">
        {creating ? m.portal_comp_creating() : m.portal_comp_create()}
      </button>
    </div>
  </div>
{/if}
