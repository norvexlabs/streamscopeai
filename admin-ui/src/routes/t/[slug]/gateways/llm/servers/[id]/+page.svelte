<script lang="ts">
  // One upstream server: its replica endpoints and which models each serves.
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, isOverridableUpstreamError, serverDeleteText } from '#lib/api-helpers.js';
  import { goto } from '$app/navigation';
  import { thref } from '#lib/tenant.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { formatDuration, formatNumber, formatTimeAgo } from '#lib/formatters.js';
  import { ENDPOINT_STATUS, breakerTitle, endpointStatus, isOutOfRotation, keptReason, moveEndpoint, removalSummary } from '#lib/endpoints.js';
  import { DECISION_FORMAT, UPSTREAM_FORMATS, UPSTREAM_TRANSPORTS } from '#lib/constants.js';
  import { PROVIDER_DEFAULTS } from '#lib/generated/providers.js';
  import { providerSeeds } from '#lib/provider-seeds.js';
  import { syncStatus } from '#lib/sync-status.js';
  import {
    applyProvider,
    applyTransport,
    canModelSync,
    isEmptyPatch,
    providerPublishesModelList,
    patchNeedsProbe,
    serverPatch,
    transportOwnsUrl,
    transportPassThroughOnly,
    urlRequired,
    type ProviderSeeds,
    type ServerForm,
  } from '#lib/server-form.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import MembershipMatrix from '#lib/components/endpoints/MembershipMatrix.svelte';
  import TransportHelp from '#lib/components/llm/TransportHelp.svelte';
  import UpstreamWriteError from '#lib/components/llm/UpstreamWriteError.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import ScopePicker from '#lib/components/forms/ScopePicker.svelte';
  import { fieldsForMode, qosModeOf, type QosMode } from '#lib/qos.js';
  import { formatShare } from '#lib/formatters.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type Server = components['schemas']['ServerDetailResponse'];
  type Endpoint = components['schemas']['EndpointResponse'];
  type Membership = components['schemas']['ServerMembershipResponse'];
  type Preview = components['schemas']['EndpointDiscoveryPreview'];
  type Probe = components['schemas']['EngineProbeResponse'];

  const endpointCount = (count: number) => (count === 1 ? m.llm_count_endpoints_one() : m.llm_count_endpoints_other({ count }));
  const modelCount = (count: number) => (count === 1 ? m.llm_count_models_one() : m.llm_count_models_other({ count }));

  const id = $derived(params.id);
  const slug = $derived(params.slug);

  let server = $state<Server | null>(null);
  let endpoints = $state<Endpoint[]>([]);
  let membership = $state<Membership | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  // The server itself comes first: this page is where a server is configured,
  // and its health rides above the tabs so no tab trades one for the other.
  type ServerTab = 'server' | 'endpoints' | 'models' | 'scheduling';
  const TABS = ['server', 'endpoints', 'models', 'scheduling'] as const satisfies readonly ServerTab[];
  const tab = useTabState<ServerTab>(TABS, 'server');

  // A plain counter, not $state: read before the first await, a $state would
  // make the effect below depend on it and reload in a loop.
  let loadGen = 0;
  async function load(serverId: string) {
    const gen = ++loadGen;
    const [s, e, served] = await Promise.all([
      adminApi.GET('/api/v1/admin/servers/{id}', { params: { path: { id: serverId } } }),
      adminApi.GET('/api/v1/admin/servers/{id}/endpoints', { params: { path: { id: serverId }, query: { limit: 500 } } }),
      adminApi.GET('/api/v1/admin/servers/{id}/membership', { params: { path: { id: serverId } } }),
    ]);
    if (gen !== loadGen) return;
    loading = false;
    if (s.error || !s.data) {
      loadError = extractError(s.error, m.llm_server_load_failed());
      return;
    }
    loadError = '';
    server = s.data;
    endpoints = e.data?.items ?? [];
    membership = served.data ?? null;
    if (e.error) toast.error(m.llm_server_load_endpoints_failed(), { body: extractError(e.error) });
    if (served.error) toast.error(m.llm_server_load_membership_failed(), { body: extractError(served.error) });
  }

  $effect(() => {
    if (id) void load(id);
  });

  const healthyCount = $derived(endpoints.filter((e) => endpointStatus(e) === 'healthy').length);
  const downCount = $derived(endpoints.filter((e) => isOutOfRotation(endpointStatus(e))).length);
  const assumedEndpoints = $derived(endpoints.filter((e) => e.membership === 'assumed' && e.enabled));
  const mismatchedModels = $derived(
    membership?.models.filter((m) => m.window_mismatch || m.identity_mismatch) ?? [],
  );
  const missingReports = $derived(endpoints.reduce((n, e) => n + e.mismatched_models, 0));
  const canReplicate = $derived(!!server && server.transport === 'default' && !server.byok);

  // --- Server settings ------------------------------------------------------
  // Everything about the server itself. The URL is deliberately NOT one of
  // them while the server can have replicas: there is no "the server's URL"
  // then, only endpoints, and writing one here would rewrite the primary
  // replica and reset its discovery. A server that cannot replicate has
  // exactly one endpoint whose URL the API only accepts through this form.
  let seeds = $state<ProviderSeeds>({});
  let settingsSeededId = $state('');
  let initialForm = $state<ServerForm | null>(null);
  let form = $state<ServerForm>({
    name: '', provider: '', api_key: '', upstream_url: '',
    upstream_api_format: '', chat_endpoint_path: '', transport: '',
  });
  let savingSettings = $state(false);
  let settingsError = $state('');
  let settingsErrorCode = $state<string | null>(null);
  let autoSync = $state(false);
  let deleteOpen = $state(false);
  let deleting = $state(false);

  void providerSeeds().then((s) => (seeds = s));

  // A saved server, as either shape the API answers with: the page's own read
  // (`ServerDetailResponse`) or a write's echo (`ServerResponse`).
  type StoredServer = Pick<
    Server,
    'id' | 'name' | 'provider' | 'upstream_url' | 'upstream_api_format'
      | 'chat_endpoint_path' | 'transport' | 'auto_sync_enabled'
  >;

  function formOf(s: StoredServer): ServerForm {
    return {
      name: s.name,
      provider: s.provider,
      api_key: '',
      upstream_url: s.upstream_url ?? '',
      upstream_api_format: s.upstream_api_format,
      chat_endpoint_path: s.chat_endpoint_path ?? '',
      transport: s.transport,
    };
  }

  function seedSettings(s: StoredServer) {
    settingsSeededId = s.id;
    initialForm = formOf(s);
    form = formOf(s);
    autoSync = s.auto_sync_enabled;
  }

  // Seeded once per server, so a reload triggered by a sibling action cannot
  // clobber an unsaved edit.
  $effect(() => {
    if (server && settingsSeededId !== server.id) seedSettings(server);
  });

  const ownsUrl = $derived(transportOwnsUrl(form.transport));
  // Whether the address belongs to the ENDPOINTS rather than to this form.
  // Judged on the PENDING transport, not the saved one: picking a transport
  // that owns its URL moves the address back here, and gating on the stored
  // value would leave an operator who just chose Azure with no field to put
  // the resource URL in — and a save that probes the old host.
  const addressIsEndpoints = $derived(canReplicate && !ownsUrl);
  const urlIsRequired = $derived(urlRequired(form, seeds, !!server?.byok));
  // A required address that has been blanked: the API would answer 400, or —
  // worse, where the provider has a default — silently re-derive one and
  // rewrite the primary endpoint to it.
  const addressMissing = $derived(!addressIsEndpoints && urlIsRequired && !form.upstream_url.trim());
  // The provider no longer matches the address the endpoints hold. The address
  // is not this form's to change, so say so rather than moving it silently.
  const providerLeftAddressBehind = $derived(
    addressIsEndpoints && !!initialForm && form.provider !== initialForm.provider,
  );
  const providerLabelFor = (value: string) =>
    PROVIDER_DEFAULTS.find((p) => p.value === value)?.label ?? value;
  const providerLabel = $derived(providerLabelFor(form.provider));
  // The STORED provider's label, for the sentences that describe the saved
  // server rather than the form: an unsaved pick must not relabel what
  // discovery is doing right now.
  const savedProviderLabel = $derived(server ? providerLabelFor(server.provider) : '');
  const primaryUrl = $derived(endpoints.find((e) => e.primary)?.url ?? server?.upstream_url ?? '');
  // Discovery describes the SAVED server — its toggle writes the stored row the
  // moment it is flipped — so it is judged on the stored values, never on an
  // unsaved pick in the form beside it.
  const discoverable = $derived(!!server && !server.byok && canModelSync(server));
  // What the last discovery run actually did. A run that FAILED still stamps
  // the timestamp, so a page showing only "last run 2 minutes ago" reports a
  // failure as a success.
  const lastSync = $derived(syncStatus(server));
  const pendingPatch = $derived(initialForm ? serverPatch(initialForm, form) : {});
  const settingsDirty = $derived(!isEmptyPatch(pendingPatch));

  function pickProvider(next: string) {
    // While the address belongs to the endpoints it is not this form's to
    // change; once a transport that owns its URL is pending, it is.
    form = applyProvider(form, next, seeds, addressIsEndpoints);
  }

  function pickTransport(next: string) {
    form = applyTransport(form, next, seeds);
  }

  // The fields are frozen for the duration, not just the button: a save carries
  // a reachability probe that can take seconds, and the answer re-seeds the
  // form — anything typed in the meantime would be discarded without ever
  // having been sent.
  async function saveSettings(opts: { force?: boolean } = {}) {
    if (!initialForm) return;
    savingSettings = true;
    settingsError = '';
    settingsErrorCode = null;
    const { data, error } = await adminApi.PATCH('/api/v1/admin/servers/{id}', {
      params: { path: { id } },
      // The backend probes the upstream on every write unless told not to, so a
      // rename would be refused whenever the engine happens to be down — for an
      // edit the probe could not validate either way.
      body: { ...pendingPatch, force: opts.force || !patchNeedsProbe(pendingPatch) || undefined },
    });
    savingSettings = false;
    if (error || !data) {
      settingsError = extractError(error, m.llm_server_save_failed());
      settingsErrorCode = extractErrorCode(error);
      return;
    }
    toast.success(m.llm_server_saved());
    // Re-seed from the WRITE'S OWN ANSWER, so the next save's diff is taken
    // against what was stored rather than against what was typed, and the
    // credential box clears after a rotation. Not from the reload below: that
    // can return early to a concurrent load and leave the pre-save row in
    // place, which would silently revert the fields just saved — and the
    // seeding effect could never correct it, the server id being unchanged.
    seedSettings(data);
    await load(id);
  }

  async function saveAutoSync(next: boolean): Promise<boolean> {
    const saved = id;
    const { error } = await adminApi.PATCH('/api/v1/admin/servers/{id}', {
      params: { path: { id } },
      body: { auto_sync_enabled: next, force: true },
    });
    if (error) {
      toast.error(m.llm_server_autosync_failed(), { body: extractError(error) });
      return false;
    }
    void load(id);
    // The page may show another server by now: its switch is not this one's.
    return id === saved;
  }

  async function deleteServer() {
    deleteOpen = false;
    deleting = true;
    const { data, error } = await adminApi.DELETE('/api/v1/admin/servers/{id}', { params: { path: { id } } });
    deleting = false;
    if (error) {
      toast.error(m.llm_server_delete_failed(), { body: extractError(error) });
      return;
    }
    const left = serverDeleteText(data);
    if (left.orphaned) toast.warning(m.llm_server_routes_orphaned(), left.text);
    // The answer names the keys a pass-through's server delete revoked.
    else toast.success(m.llm_server_deleted(), left.text);
    await goto(thref(slug, server?.byok ? '/gateways/llm?tab=passthrough' : '/gateways/llm?tab=upstream'));
  }

  // --- QoS ------------------------------------------------------------------
  // What the gateway does with this server's traffic under load, and whether it
  // reads the engines' own metrics. Seeded from the first read of each server
  // and from a save's own answer — never from a reload, so a sibling reload
  // cannot clobber an unsaved edit.
  let schedSeededId = $state('');
  let schedMode = $state<QosMode>('off');
  const QOS_MODES: { value: QosMode; label: string; description: string }[] = [
    { value: 'off', label: m.common_off(), description: m.llm_server_mode_off_text() },
    { value: 'engine_priority', label: m.llm_server_mode_engine(), description: m.llm_server_mode_engine_text() },
    { value: 'gateway', label: m.llm_server_mode_gateway(), description: m.llm_server_mode_gateway_text() },
  ];
  let schedPriority = $state(false);
  let schedMaxInFlight = $state<number | undefined>(undefined);
  let schedWaiting = $state<number | undefined>(undefined);
  let schedEngineMetrics = $state(false);
  /** 'learned': the in-flight limit follows the engine's KV cache; 'fixed': it is the number set. */
  let schedCapacity = $state<'fixed' | 'learned'>('fixed');
  /** A learned limit's token-latency target — automatic, the figure set, or
   *  none; kept while the limit is fixed. */
  type ItlTargetMode = components['schemas']['ItlTarget']['type'];
  let schedItlMode = $state<ItlTargetMode>('auto');
  /** The figure of a fixed target, in ms; kept while another mode is shown. */
  let schedItlTarget = $state<number | undefined>(undefined);
  const ITL_TARGET_MODES = [
    { value: 'auto', label: m.llm_server_itl_auto(), description: m.llm_server_itl_auto_text() },
    { value: 'fixed', label: m.llm_server_itl_fixed(), description: m.llm_server_itl_fixed_text() },
    { value: 'off', label: m.common_off(), description: m.llm_server_itl_off_text() },
  ];
  const CAPACITY_MODES = [
    { value: 'learned', label: m.llm_server_capacity_learned(), description: m.llm_server_capacity_learned_text() },
    { value: 'fixed', label: m.llm_server_capacity_fixed(), description: m.llm_server_capacity_fixed_text() },
  ];
  let schedError = $state('');
  let savingSched = $state(false);
  let gatewayReplicas = $state<number | null>(null);

  // The QoS fields of a stored server, in either shape the API answers with:
  // the page's own read or a write's echo.
  type StoredScheduling = Pick<
    Server,
    'id' | 'scheduling_dialect' | 'gated' | 'max_in_flight' | 'waiting_threshold'
      | 'engine_metrics' | 'adaptive_concurrency' | 'adaptive_itl_target'
  >;

  function seedScheduling(s: StoredScheduling) {
    schedSeededId = s.id;
    schedMode = qosModeOf(s);
    schedPriority = s.scheduling_dialect === 'vllm_priority';
    schedMaxInFlight = s.max_in_flight ?? undefined;
    schedWaiting = s.waiting_threshold ?? undefined;
    schedEngineMetrics = s.engine_metrics;
    schedCapacity = s.adaptive_concurrency ? 'learned' : 'fixed';
    schedItlMode = s.adaptive_itl_target.type;
    schedItlTarget = s.adaptive_itl_target.type === 'fixed' ? s.adaptive_itl_target.ms : undefined;
  }

  $effect(() => {
    if (server && schedSeededId !== server.id) {
      seedScheduling(server);
      probe = null;
      void loadReplicas();
    }
  });

  /** What the automatic token-latency target is now — the slowest engine's —
   *  read with the server (so a reload after a save brings it); `null` while
   *  learning. */
  const autoItlTarget = $derived(server?.auto_itl_target_ms ?? null);
  const isVllm = $derived(server?.vllm_engine ?? false);

  async function loadReplicas() {
    const { data } = await adminApi.GET('/api/v1/admin/qos-classes/deployment-limits', {});
    gatewayReplicas = data?.gateway_replicas ?? null;
  }

  /** Endpoints with limits of their own, which gate whatever the server says. */
  // Every endpoint with limits of its own — a disabled one's come back when it
  // is enabled — and, of those, the enabled ones, which gate now.
  const endpointOverrides = $derived(endpoints.filter((e) => e.max_in_flight != null || e.waiting_threshold != null));
  const activeOverrides = $derived(endpointOverrides.filter((e) => e.enabled));

  /** A queue bound — the server's, or an endpoint's own — cannot apply unread,
   *  so it keeps the reading on. */
  const learned = $derived(schedMode === 'gateway' && schedCapacity === 'learned');
  const metricsForced = $derived(
    learned ||
      (schedMode === 'gateway' && (schedWaiting !== undefined || activeOverrides.some((e) => e.waiting_threshold != null))),
  );

  async function saveScheduling() {
    const fields = fieldsForMode(schedMode, {
      max_in_flight: schedMaxInFlight ?? null,
      waiting_threshold: schedWaiting ?? null,
      engine_priority: schedPriority,
      adaptive: schedCapacity === 'learned',
      endpoint_bounds: activeOverrides.length > 0,
      endpoint_queue_bounds: endpointOverrides.some((e) => e.waiting_threshold != null),
    });
    if ('error' in fields) {
      schedError = fields.error;
      return;
    }
    // Refused here rather than bent into range: a 0 meant as "no target" must
    // not be saved as a 1 ms target that holds every engine at one request.
    if (learned && schedItlMode === 'fixed' && (schedItlTarget == null || schedItlTarget < 1 || schedItlTarget > 60000)) {
      schedError = m.llm_server_itl_range();
      return;
    }
    schedError = '';
    savingSched = true;
    // One write: a mode that holds nothing also clears every endpoint's own
    // bounds, in the same transaction server-side. What the switch showed is
    // what is stored — shown on because a queue bound forces it, it stays on
    // once the bound is removed.
    const { data, error } = await adminApi.PATCH('/api/v1/admin/servers/{id}', {
      params: { path: { id } },
      body: {
        ...fields,
        engine_metrics: schedEngineMetrics || metricsForced,
        // Only while the limit is learned, where the picker shows: a hidden
        // control must neither refuse the save nor change what is stored.
        // Whole milliseconds: the field is an integer, and a typed fraction
        // must not fail the whole save.
        ...(learned
          ? {
              adaptive_itl_target:
                schedItlMode === 'fixed' && schedItlTarget != null
                  ? { type: 'fixed' as const, ms: Math.round(schedItlTarget) }
                  : { type: schedItlMode === 'off' ? ('off' as const) : ('auto' as const) },
            }
          : {}),
        clear_endpoint_bounds: schedMode !== 'gateway',
        force: true,
      },
    });
    savingSched = false;
    if (error || !data) {
      schedError = extractError(error, m.llm_server_qos_save_failed());
      return;
    }
    toast.success(m.llm_server_qos_saved());
    // Re-seed from the WRITE'S OWN ANSWER, never by re-arming the seeding
    // effect: that runs before the reload below lands, against the row read
    // before the save, and would show — and a second save write back — the
    // previous values.
    seedScheduling(data);
    await load(id);
  }

  // --- Engine probe ---------------------------------------------------------
  let probe = $state<Probe | null>(null);
  /** Engines the probe has seen queueing, each with its own suggestion. */
  const probeSuggestions = $derived((probe?.endpoints ?? []).filter((p) => p.suggested_max_in_flight != null));
  /** The engines run different numbers at once while queueing (another GPU,
   *  other engine settings): one server-wide limit would hold the bigger to
   *  the smaller's batch, so limits are suggested per endpoint. */
  const probeEnginesDiffer = $derived(new Set(probeSuggestions.map((p) => p.suggested_max_in_flight)).size > 1);
  let probing = $state(false);

  async function runProbe() {
    probing = true;
    const { data, error } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/probe-engine', {
      params: { path: { id } },
    });
    probing = false;
    if (error || !data) {
      toast.error(m.llm_server_probe_failed(), { body: extractError(error) });
      return;
    }
    probe = data;
    gatewayReplicas = data.gateway_replicas;
  }

  // Relearn: the engines now run another model or other settings. Every
  // gateway forgets the learned limits and the probe reads from now on.
  let relearning = $state(false);
  async function relearn() {
    relearning = true;
    const { error } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/relearn', {
      params: { path: { id } },
    });
    relearning = false;
    if (error) {
      toast.error(m.llm_server_relearn_failed(), { body: extractError(error) });
      return;
    }
    probe = null;
    toast.success(m.llm_server_relearn_done());
  }

  // --- Add endpoint ---------------------------------------------------------
  let addOpen = $state(false);
  let addUrl = $state('');
  let addWeight = $state<number | undefined>(1);
  let addForce = $state(false);
  /** The server's key again: asked for once the gateway says the host is new. */
  let addKey = $state('');
  let addNeedsKey = $state(false);
  let adding = $state(false);
  let addError = $state('');
  let preview = $state<Preview | null>(null);
  let previewing = $state(false);

  function openAdd() {
    addUrl = '';
    addWeight = 1;
    addForce = false;
    addKey = '';
    addNeedsKey = false;
    addError = '';
    preview = null;
    addOpen = true;
  }

  async function discover() {
    previewing = true;
    preview = null;
    const { data, error } = await adminApi.POST('/api/v1/admin/servers/{id}/endpoints/actions/discover', {
      params: { path: { id } },
      body: { url: addUrl.trim(), api_key: addKey || undefined },
    });
    previewing = false;
    if (error || !data) {
      addError = extractError(error, m.llm_endpoint_discovery_failed());
      if (extractErrorCode(error) === 'stored_secret_reentry_required') addNeedsKey = true;
      return;
    }
    addError = '';
    preview = data;
  }

  async function saveAdd() {
    adding = true;
    const { error } = await adminApi.POST('/api/v1/admin/servers/{id}/endpoints', {
      params: { path: { id } },
      body: { url: addUrl.trim(), weight: addWeight ?? 1, api_key: addKey || undefined, force: addForce },
    });
    adding = false;
    if (error) {
      addError = extractError(error, m.llm_server_add_failed());
      if (extractErrorCode(error) === 'stored_secret_reentry_required') addNeedsKey = true;
      // A URL the check objected to can still be saved on purpose.
      if (isOverridableUpstreamError(extractErrorCode(error))) addForce = true;
      return;
    }
    addOpen = false;
    toast.success(m.llm_server_endpoint_added());
    await load(id);
  }

  // --- Per-endpoint actions ---------------------------------------------------
  let busyId = $state<string | null>(null);

  async function setEnabled(e: Endpoint, enabled: boolean) {
    busyId = e.id;
    const { error } = await adminApi.PATCH('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', {
      params: { path: { id, endpoint_id: e.id } },
      body: { enabled },
    });
    busyId = null;
    if (error) {
      toast.error(enabled ? m.llm_server_enable_failed() : m.llm_server_disable_failed(), { body: extractError(error) });
      return;
    }
    await load(id);
  }

  async function move(e: Endpoint, delta: -1 | 1) {
    const order = moveEndpoint(endpoints.map((x) => x.id), e.id, delta);
    if (!order) return;
    busyId = e.id;
    const { error } = await adminApi.POST('/api/v1/admin/servers/{id}/endpoints/actions/reorder', {
      params: { path: { id } },
      body: { endpoint_ids: order },
    });
    busyId = null;
    if (error) {
      toast.error(m.llm_server_reorder_failed(), { body: extractError(error) });
      return;
    }
    await load(id);
  }

  let editing = $state<Endpoint | null>(null);
  let editUrl = $state('');
  let editWeight = $state<number | undefined>(1);
  let editMaxInFlight = $state<number | undefined>(undefined);
  let editWaiting = $state<number | undefined>(undefined);
  let editError = $state('');
  let editForce = $state(false);
  let editKey = $state('');
  let editNeedsKey = $state(false);
  let saving = $state(false);

  /** Open an endpoint's editor; `suggestedInFlight` pre-fills its limit with
   *  the probe's suggestion for that engine, to review before saving. */
  function openEdit(e: Endpoint, suggestedInFlight?: number) {
    editing = e;
    editUrl = e.url;
    editWeight = e.weight;
    editMaxInFlight = suggestedInFlight ?? e.max_in_flight ?? undefined;
    editWaiting = e.waiting_threshold ?? undefined;
    editError = '';
    editForce = false;
    editKey = '';
    editNeedsKey = false;
  }

  async function saveEdit() {
    if (!editing) return;
    saving = true;
    const changedUrl = editUrl.trim() !== editing.url;
    const { error } = await adminApi.PATCH('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', {
      params: { path: { id, endpoint_id: editing.id } },
      // Only what changed: an unnamed field is left as stored, so an edit
      // opened before another save cannot write back a stale limit.
      body: {
        url: changedUrl ? editUrl.trim() : undefined,
        api_key: (changedUrl && editKey) || undefined,
        weight: editWeight,
        max_in_flight: (editMaxInFlight ?? null) !== (editing.max_in_flight ?? null) ? (editMaxInFlight ?? null) : undefined,
        waiting_threshold:
          (editWaiting ?? null) !== (editing.waiting_threshold ?? null) ? (editWaiting ?? null) : undefined,
        force: editForce,
      },
    });
    saving = false;
    if (error) {
      editError = extractError(error, m.llm_server_endpoint_save_failed());
      // A URL the check objected to can still be saved on purpose.
      if (isOverridableUpstreamError(extractErrorCode(error))) editForce = true;
      if (extractErrorCode(error) === 'stored_secret_reentry_required') editNeedsKey = true;
      return;
    }
    editing = null;
    await load(id);
  }

  let removing = $state<{ endpoint: Endpoint; message: string } | null>(null);

  async function askRemove(e: Endpoint) {
    busyId = e.id;
    const { data, error } = await adminApi.DELETE('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', {
      params: { path: { id, endpoint_id: e.id }, query: { dry_run: true } },
    });
    busyId = null;
    if (error || !data) {
      toast.error(m.llm_server_cannot_remove(), { body: extractError(error) });
      return;
    }
    removing = { endpoint: e, message: removalSummary(data, e.url) };
  }

  async function confirmRemove() {
    if (!removing) return;
    const e = removing.endpoint;
    removing = null;
    busyId = e.id;
    const { data, error } = await adminApi.DELETE('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', {
      params: { path: { id, endpoint_id: e.id } },
    });
    busyId = null;
    if (error || !data) {
      toast.error(m.llm_server_remove_failed(), { body: extractError(error) });
      return;
    }
    toast.success(
      m.llm_server_endpoint_removed(),
      data.retired_models.length ? m.llm_server_retired_models({ models: data.retired_models.join(', ') }) : undefined,
    );
    await load(id);
  }
</script>

{#if loading}
  <div class="p-8 space-y-6">
    <Skeleton variant="card" count={1} rounded="rounded-xl" />
    <Skeleton count={6} />
  </div>
{:else if loadError || !server}
  <div class="p-8">
    <EmptyState title={m.llm_server_not_available()} body={loadError || m.llm_server_not_found()} />
  </div>
{:else}
  {const srv = $derived(server)}
  <TabbedPage
    title={srv.name}
    subtitle={`${srv.provider} · ${endpointCount(endpoints.length)} · ${modelCount(srv.model_count)}`}
    tabs={[
      { id: 'server', label: m.common_server() },
      { id: 'endpoints', label: m.llm_server_endpoints() },
      { id: 'models', label: m.common_models() },
      { id: 'scheduling', label: 'QoS' },
    ]}
    activeTab={tab.current}
    onTabChange={(t) => (tab.current = t)}
  >
    {#snippet actions()}
      <!-- This page configures the server; its load, latency and scheduling
           live on its dashboard. -->
      <a href={thref(slug, `/dashboard/servers/${id}`)} class="text-sm text-(--accent) hover:text-(--accent-hover) inline-flex items-center gap-1" data-server-dashboard-link>
        <Icon name="edge" size="sm" color="currentColor" /> {m.llm_server_view_dashboard()}
      </a>
      <a href={thref(slug, '/gateways/llm')} class="text-sm text-(--accent) hover:text-(--accent-hover) inline-flex items-center gap-1">
        <Icon name="arrowLeft" size="sm" color="currentColor" /> {m.llm_server_back_to_gateway()}
      </a>
    {/snippet}

    <!-- Health rides above the tabs: configuring a server and knowing whether
         it is answering are the same visit, so neither costs the other. -->
    {#snippet filterBar()}
      {#if endpoints.length > 0 && downCount === endpoints.filter((e) => e.enabled).length}
        <!-- Above the tabs, not on one: a server with nothing left in rotation
             is the whole page's news, and which tab it is read from must not
             decide whether it is seen at all. -->
        <div class="mb-4">
          <Callout severity="error" title={m.llm_server_all_down()}>
            {m.llm_server_all_down_text()}
          </Callout>
        </div>
      {/if}
      <MetricGrid class="mb-6" data-testid="server-health">
        <MetricCard label={m.llm_server_card_healthy()} value={`${healthyCount}/${endpoints.length}`} icon="reliability" subtitle={m.llm_server_card_healthy_sub()} />
        <MetricCard label={m.llm_endpoint_breaker_open()} value={downCount} icon="errorCircle" iconTone={downCount > 0 ? 'error' : 'neutral'} subtitle={m.llm_server_card_open_sub()} />
        <MetricCard label={m.common_models()} value={srv.model_count} icon="cube" subtitle={m.llm_server_card_models_sub()} />
        <!-- Value, colour and subtitle all read ONE answer, so the tile cannot
             contradict the panel below it. The icon is category identity and
             never moves; `valueColor` is the data-driven channel. -->
        <MetricCard
          label={m.llm_server_last_sync()}
          value={lastSync ? (lastSync.age ?? '--') : m.llm_server_never()}
          icon="refresh"
          valueColor={lastSync && !lastSync.ok ? 'var(--error-text)' : 'var(--text-primary)'}
          subtitle={lastSync && !lastSync.ok ? m.llm_server_last_run_failed() : srv.auto_sync_enabled ? m.llm_server_autosync_on() : m.llm_server_autosync_off()}
        />
      </MetricGrid>
    {/snippet}

    {#snippet children(active)}
      {#if active === 'server'}
        <div class="space-y-4 max-w-2xl" data-testid="server-settings">
          <div class="card p-5 space-y-4">
            <div class="flex items-center gap-2">
              <ProviderIcon name={srv.provider} size="lg" className="text-(--text-secondary)" />
              <h3 class="text-sm font-semibold text-(--text-primary)">{providerLabel}</h3>
              {#if srv.byok}
                <ByokBadge title={m.llm_wizard_byok_badge()} />
              {:else if srv.has_credential}
                <TagBadge color="teal" title={m.llm_server_credential_set_title()}>{m.llm_server_credential_set()}</TagBadge>
              {:else}
                <TagBadge color="amber" title={m.llm_server_no_credential_title()}>{m.llm_server_no_credential()}</TagBadge>
              {/if}
              {#if !srv.enabled}<TagBadge color="neutral">{m.common_disabled()}</TagBadge>{/if}
            </div>

            <FormField label={m.common_name()} for="srv-name">
              <TextInput id="srv-name" bind:value={form.name} disabled={savingSettings} />
            </FormField>

            <FormField label={m.common_provider()} for="srv-provider">
              <SelectInput id="srv-provider" value={form.provider} disabled={savingSettings} onchange={(e) => pickProvider((e.currentTarget as HTMLSelectElement).value)}>
                {#each PROVIDER_DEFAULTS as p (p.value)}<option value={p.value}>{p.label}</option>{/each}
              </SelectInput>
            </FormField>

            {#if addressIsEndpoints}
              <!-- Replicas make "the server's URL" meaningless: the addresses
                   are the endpoints, and the primary is simply the first. -->
              <FormField label={m.common_address()}>
                <div class="flex items-baseline gap-2 flex-wrap px-2.5 py-1.5 rounded-lg border border-(--border) bg-(--bg-primary)/50">
                  <span class="font-mono text-xs text-(--text-primary) break-all">{primaryUrl || '--'}</span>
                  <TagBadge color="blue">{m.llm_server_primary()}</TagBadge>
                  <button
                    onclick={() => (tab.current = 'endpoints')}
                    class="ml-auto text-xs font-medium text-(--accent) hover:text-(--accent-hover)"
                    data-testid="to-endpoints"
                  >{endpointCount(endpoints.length)} →</button>
                </div>
              </FormField>
              {#if providerLeftAddressBehind}
                <Callout severity="warning" title={m.llm_server_old_address()}>
                  {m.llm_server_old_address_text({ url: primaryUrl, provider: providerLabel })}
                </Callout>
              {/if}
            {:else}
              <FormField
                label={m.common_address()}
                for="srv-url"
                help={m.llm_server_address_help()}
              >
                <TextInput id="srv-url" bind:value={form.upstream_url} mono disabled={savingSettings} placeholder={urlIsRequired ? m.llm_wizard_url_placeholder() : m.llm_server_provider_default()} />
              </FormField>
            {/if}

            {#if !srv.byok}
              <FormField
                label={form.transport === 'azure_openai_entra' ? m.llm_wizard_entra_credential() : m.common_api_key()}
                for="srv-key"
                help={m.llm_server_key_help()}
              >
                <TextInput id="srv-key" bind:value={form.api_key} type="password" disabled={savingSettings} placeholder={m.llm_server_key_placeholder()} />
              </FormField>
            {/if}

            <FormField label={m.common_transport()} for="srv-transport">
              <SelectInput id="srv-transport" value={form.transport} disabled={savingSettings} onchange={(e) => pickTransport((e.currentTarget as HTMLSelectElement).value)}>
                {#each UPSTREAM_TRANSPORTS as t (t.value)}<option value={t.value} disabled={!srv.byok && transportPassThroughOnly(t.value)}>{t.label}</option>{/each}
              </SelectInput>
              <TransportHelp transport={form.transport} />
            </FormField>

            <FormField label={m.llm_wizard_protocol()} for="srv-format" help={form.upstream_api_format === DECISION_FORMAT ? m.llm_wizard_protocol_decision_help() : m.llm_wizard_protocol_help()}>
              <SelectInput id="srv-format" bind:value={form.upstream_api_format} disabled={savingSettings}>
                {#each UPSTREAM_FORMATS as f (f.value)}<option value={f.value}>{f.label}</option>{/each}
              </SelectInput>
            </FormField>

            {#if !ownsUrl && form.upstream_api_format !== DECISION_FORMAT}
              <FormField
                label={m.llm_wizard_chat_path()}
                for="srv-path"
                help={m.llm_server_chat_path_help()}
              >
                <TextInput id="srv-path" bind:value={form.chat_endpoint_path} mono disabled={savingSettings} placeholder="/v1/chat/completions" />
              </FormField>
            {/if}

            {#if settingsError}
              <UpstreamWriteError
                message={settingsError}
                code={settingsErrorCode}
                retryLabel={m.llm_server_save_anyway()}
                busy={savingSettings}
                onretry={() => saveSettings({ force: true })}
              />
            {/if}

            <button
              onclick={() => saveSettings()}
              disabled={savingSettings || !settingsDirty || !form.name.trim() || addressMissing}
              data-testid="save-server"
              class="btn-primary py-1.5"
            >{savingSettings ? m.common_saving() : settingsDirty ? m.llm_server_save() : m.common_saved()}</button>
          </div>

          <div class="card p-5 space-y-3">
            <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_server_discovery()}</h3>
            {#if srv.byok}
              <p class="text-xs text-(--text-secondary)">{m.llm_server_discovery_byok()}</p>
            {:else if !discoverable}
              <p class="text-xs text-(--text-secondary)">
                {#if !providerPublishesModelList(srv.provider)}
                  {m.llm_server_no_list_provider({ provider: savedProviderLabel })}
                {:else}
                  {m.llm_server_no_list_transport({ transport: UPSTREAM_TRANSPORTS.find((t) => t.value === srv.transport)?.label ?? srv.transport })}
                {/if}
                {m.llm_server_add_by_name()}
              </p>
            {:else}
              <ToggleSetting
                label={m.llm_server_autosync()}
                description={m.llm_server_autosync_help()}
                bind:value={autoSync}
                save={saveAutoSync}
              />
              {#if lastSync && !lastSync.ok}
                <Callout severity="error" title={m.llm_server_discovery_failed()}>
                  {m.llm_server_discovery_failed_text({ detail: lastSync.detail })}
                </Callout>
              {/if}
              <p class="text-xs text-(--text-secondary)" data-testid="server-last-sync">
                {m.llm_server_last_run({ when: lastSync ? lastSync.label : m.llm_server_never() })}
              </p>
            {/if}
          </div>

          {#if !srv.is_builtin}
          <div class="card p-5 space-y-3">
            <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_server_delete_title()}</h3>
            <p class="text-xs text-(--text-secondary)">
              {m.llm_server_delete_text({ endpoints: endpointCount(endpoints.length), models: modelCount(srv.model_count) })}
              {#if srv.byok}
                {m.llm_server_delete_byok()}
              {/if}
            </p>
            <button
              onclick={() => (deleteOpen = true)}
              disabled={deleting}
              data-testid="delete-server"
              class="px-4 py-1.5 text-sm font-medium rounded-lg border border-(--error-border) text-(--error-text) hover:bg-(--error)/10 transition-colors disabled:opacity-50"
            >{deleting ? m.common_deleting() : m.llm_server_delete()}</button>
          </div>
          {/if}
        </div>
      {:else if active === 'endpoints'}
        <div class="space-y-4">
        {#if missingReports > 0}
          <Callout severity="warning" title={m.llm_server_model_missing()}>
            {m.llm_server_model_missing_text()}
          </Callout>
        {/if}
        {#if assumedEndpoints.length > 0}
          <Callout severity="info" title={assumedEndpoints.length === 1 ? m.llm_server_not_listed_one() : m.llm_server_not_listed_other({ count: assumedEndpoints.length })}>
            {m.llm_server_not_listed_text()}
          </Callout>
        {/if}
        <div class="card overflow-hidden">
          <div class="px-5 py-3 flex items-center gap-3 border-b border-(--border)">
            <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_server_endpoints()}</h3>
            <HelpTooltip body={m.llm_server_endpoints_help()} />
            {#if canReplicate}
              <button onclick={openAdd} class="ml-auto text-xs font-medium text-(--accent) hover:text-(--accent-hover)" data-testid="add-endpoint">{m.llm_server_add_endpoint_plus()}</button>
            {:else}
              <span class="ml-auto text-xs text-(--text-secondary)">
                {srv.byok ? m.llm_server_one_endpoint_byok() : m.llm_server_one_endpoint_transport()}
              </span>
            {/if}
          </div>
          <div class="overflow-x-auto">
            <table class="w-full text-sm">
              <thead>
                <tr class="border-b border-(--border) bg-(--bg-primary)/50">
                  <th class="px-4 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_server_col_order()}</th>
                  <th class="px-4 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_status()}</th>
                  <th class="px-4 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">URL</th>
                  <th class="px-4 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_server_weight()}</th>
                  <th class="px-4 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_models()}</th>
                  <th class="px-4 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_server_col_last_discovery()}</th>
                  <th class="px-4 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
                </tr>
              </thead>
              <tbody>
                {#each endpoints as e, i (e.id)}
                  {const status = $derived(endpointStatus(e))}
                  <tr class="border-b border-(--border)" data-endpoint-row={e.url}>
                    <td class="px-4 py-2 whitespace-nowrap">
                      <button onclick={() => move(e, -1)} disabled={i === 0 || busyId !== null} aria-label={m.llm_server_move_up()} class="disabled:opacity-30"><Icon name="chevronUp" size="sm" tone="neutral" /></button>
                      <button onclick={() => move(e, 1)} disabled={i === endpoints.length - 1 || busyId !== null} aria-label={m.llm_server_move_down()} class="disabled:opacity-30"><Icon name="chevronDown" size="sm" tone="neutral" /></button>
                    </td>
                    <td class="px-4 py-2">
                      <StatusChip
                        {...ENDPOINT_STATUS[status]}
                        {status}
                        title={isOutOfRotation(status)
                          ? breakerTitle(e.health, formatTimeAgo(e.health.down_since))
                          : status === 'engine_silent'
                            ? e.health.silent_gateways === 1
                              ? m.llm_server_silent_one()
                              : m.llm_server_silent_other({ count: e.health.silent_gateways })
                            : status === 'discovery_failed'
                              ? (e.last_discovery?.reason ?? undefined)
                              : undefined}
                      />
                    </td>
                    <td class="px-4 py-2">
                      <Copyable value={e.url} />
                      {#if e.primary}
                        <TagBadge color="blue" class="ml-1" title={m.llm_server_primary_title()}>{m.llm_server_primary()}</TagBadge>
                      {/if}
                    </td>
                    <td class="px-4 py-2 text-right font-mono text-xs">{e.weight}</td>
                    <td class="px-4 py-2 text-xs text-(--text-secondary)">
                      {#if e.membership === 'assumed'}
                        <span title={m.llm_server_assumed_title()}>{m.llm_server_assumed()}</span>
                      {:else}
                        {m.llm_server_listed({ count: e.model_count })}
                      {/if}
                      {#if e.mismatched_models > 0}
                        <TagBadge color="amber" class="ml-1" title={m.llm_server_missing_title()}>{m.llm_server_missing({ count: e.mismatched_models })}</TagBadge>
                      {/if}
                    </td>
                    <td class="px-4 py-2 text-xs text-(--text-secondary)">
                      {#if e.last_discovery_at}
                        {formatTimeAgo(e.last_discovery_at)} ·
                        {#if e.last_discovery?.ok}
                          {e.last_discovery.kept
                            ? m.llm_server_listed_kept({ count: e.last_discovery.listed ?? 0, reason: keptReason(e.last_discovery.kept) })
                            : m.llm_server_listed({ count: e.last_discovery.listed ?? 0 })}
                        {:else}
                          <span class="text-(--warning-text)">{e.last_discovery?.reason ?? m.llm_server_no_answer_lower()}</span>
                        {/if}
                      {:else}
                        --
                      {/if}
                    </td>
                    <td class="px-4 py-2 text-right whitespace-nowrap">
                      <div class="flex items-center justify-end gap-3">
                        <button onclick={() => setEnabled(e, !e.enabled)} disabled={busyId !== null} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) disabled:opacity-50">{e.enabled ? m.common_disable() : m.common_enable()}</button>
                        {#if canReplicate}
                          <button onclick={() => openEdit(e)} disabled={busyId !== null} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) disabled:opacity-50">{m.common_edit()}</button>
                          <button onclick={() => askRemove(e)} disabled={busyId !== null || endpoints.length === 1} class="text-xs font-medium text-(--error) disabled:opacity-50">{m.common_remove()}</button>
                        {/if}
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>
        </div>
      {:else if active === 'models'}
        <div class="space-y-4">
          {#if mismatchedModels.length > 0}
            <Callout severity="warning" title={mismatchedModels.length === 1 ? m.llm_server_disagree_one() : m.llm_server_disagree_other({ count: mismatchedModels.length })}>
              {m.llm_server_disagree_text({ models: mismatchedModels.map((m) => m.upstream_model).join(', ') })}
            </Callout>
          {/if}
          <div class="card overflow-hidden">
            {#if membership && membership.models.length > 0}
              <MembershipMatrix {membership} />
            {:else}
              <EmptyState title={m.llm_server_no_models()} body={m.llm_server_no_models_text()} compact />
            {/if}
          </div>
        </div>
      {:else if active === 'scheduling'}
        <!-- Frozen while a save is in flight: its answer re-seeds every field, so
             anything typed meanwhile would be discarded without ever being sent. -->
        <fieldset class="space-y-4 max-w-3xl min-w-0" disabled={savingSched} data-qos-tab>
          <div class="card p-5 space-y-4">
            <div>
              <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_server_under_load()}</h3>
              <p class="text-xs text-(--text-secondary) mt-1">
                {m.llm_server_under_load_text()}
              </p>
              <p class="text-xs text-(--text-tertiary) mt-2">
                <RichText text={m.llm_server_terms()} />
              </p>
            </div>
            <ScopePicker label={m.common_mode()} options={QOS_MODES} bind:value={schedMode} />

            {#if schedMode === 'engine_priority'}
              <Callout severity="warning" title={m.llm_server_start_engine()}>
                <RichText text={m.llm_server_start_engine_text()} />
              </Callout>
            {:else if schedMode === 'gateway'}
              <ScopePicker label={m.llm_server_in_flight_limit()} options={CAPACITY_MODES} bind:value={schedCapacity} />
              {#if learned}
                <ScopePicker label={m.llm_qos_adaptive_latency_bound()} options={ITL_TARGET_MODES} bind:value={schedItlMode} />
                {#if schedItlMode === 'fixed'}
                  <FormField
                    label={m.llm_server_itl_target()}
                    for="sched-itl-target"
                    help={m.llm_server_itl_target_help()}
                  >
                    <NumberInput id="sched-itl-target" bind:value={schedItlTarget} min={1} max={60000} step={1} placeholder="ms" />
                  </FormField>
                {/if}
                {#if schedItlMode === 'auto'}
                <p class="text-xs text-(--text-secondary)" data-qos-auto-itl>
                  {#if autoItlTarget != null}
                    <RichText text={m.llm_server_itl_auto_now({ target: formatDuration(autoItlTarget) })} />
                  {:else}
                    {m.llm_server_itl_auto_learning()}
                  {/if}
                </p>
                {/if}
                <FormField
                  label={m.llm_server_ceiling()}
                  for="sched-inflight"
                  help={m.llm_server_ceiling_help()}
                >
                  <NumberInput id="sched-inflight" bind:value={schedMaxInFlight} min={1} placeholder={m.llm_server_no_ceiling()} />
                </FormField>
              {:else}
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <FormField
                  label={m.llm_server_in_flight_per_engine()}
                  for="sched-inflight"
                  help={gatewayReplicas && gatewayReplicas > 1 && schedMaxInFlight
                    ? m.llm_server_in_flight_help_replicas({ replicas: gatewayReplicas, total: gatewayReplicas * schedMaxInFlight })
                    : m.llm_server_in_flight_help()}
                >
                  <NumberInput id="sched-inflight" bind:value={schedMaxInFlight} min={1} placeholder={m.llm_server_no_limit()} />
                </FormField>
                <FormField
                  label={m.llm_server_engine_queue_allowed()}
                  for="sched-waiting"
                  help={m.llm_server_engine_queue_help()}
                >
                  <NumberInput id="sched-waiting" bind:value={schedWaiting} min={0} placeholder={m.llm_server_not_read()} />
                </FormField>
              </div>
              {#if probeEnginesDiffer}
                <!-- One server-wide value would hold the bigger engine to the
                     smaller one's batch: suggest per endpoint instead. -->
                <p class="text-xs text-(--text-secondary)" data-qos-engines-differ>
                  {m.llm_server_engines_differ({ counts: probeSuggestions.map((p) => p.observed_peak_running).join(', ') })}
                </p>
              {:else if probe?.suggested_max_in_flight}
                <p class="text-xs text-(--text-secondary)">
                  <RichText
                    text={probe.gateway_replicas === 1
                      ? m.llm_server_suggestion_one({ running: probe.observed_peak_running ?? '--', suggested: probe.suggested_max_in_flight })
                      : m.llm_server_suggestion_other({ running: probe.observed_peak_running ?? '--', replicas: probe.gateway_replicas, suggested: probe.suggested_max_in_flight })}
                  />
                  <button class="ml-1 text-(--accent) hover:underline" onclick={() => (schedMaxInFlight = probe?.suggested_max_in_flight ?? undefined)} data-qos-use-suggestion>{m.llm_server_use_it()}</button>
                </p>
              {/if}
              {/if}
              <label class="flex items-start gap-2 text-sm text-(--text-primary)">
                <input type="checkbox" bind:checked={schedPriority} class="mt-1" data-qos-engine-priority />
                <span>
                  <RichText text={m.llm_server_send_priority()} />
                  <span class="block text-xs text-(--text-secondary)">{m.llm_server_send_priority_help()}</span>
                </span>
              </label>
            {/if}
            {#if isVllm && schedMode !== 'off'}
              <Callout severity="info" title={m.llm_server_vllm_settings()}>
                <ul class="list-disc pl-4 space-y-1.5" data-qos-vllm-settings>
                  <li>
                    <RichText text={m.llm_server_vllm_num_seqs()} strongClass="font-normal italic" />
                  </li>
                  <li>
                    <RichText text={m.llm_server_vllm_batched_tokens()} />
                  </li>
                  <li>
                    <RichText text={m.llm_server_vllm_kv_offload()} />
                  </li>
                  {#if schedMode === 'gateway'}
                    <!-- Engine-priority mode has its own warning for it, above. -->
                    <li>
                      <RichText text={m.llm_server_vllm_scheduling()} />
                    </li>
                  {/if}
                </ul>
              </Callout>
            {/if}
          </div>

          <div class="card p-5 space-y-4">
            <ToggleSetting
              label={m.llm_server_read_metrics()}
              description={metricsForced
                ? learned
                  ? m.llm_server_read_metrics_learned()
                  : m.llm_server_read_metrics_queue()
                : m.llm_server_read_metrics_help()}
              value={schedEngineMetrics || metricsForced}
              disabled={metricsForced}
              onValueChange={(v) => (schedEngineMetrics = v)}
            />
            <div class="flex items-center gap-3">
              <button onclick={runProbe} disabled={probing} class="shrink-0 px-3 py-1.5 bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-medium rounded-lg disabled:opacity-50" data-qos-probe>
                {probing ? m.llm_server_probing() : m.llm_server_probe()}
              </button>
              <span class="text-xs text-(--text-secondary)">{m.llm_server_probe_help()}</span>
            </div>
            <div class="flex items-center gap-3">
              <button onclick={relearn} disabled={relearning} class="shrink-0 px-3 py-1.5 bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-medium rounded-lg disabled:opacity-50" data-qos-relearn>
                {relearning ? m.llm_server_relearning() : m.llm_server_relearn()}
              </button>
              <span class="text-xs text-(--text-secondary)">{m.llm_server_relearn_help()}</span>
            </div>
            {#if probe}
              <div class="overflow-x-auto">
                <table class="w-full text-sm" data-qos-probe-result>
                  <thead>
                    <tr class="border-b border-(--border) text-xs text-(--text-secondary) uppercase tracking-wider">
                      <th class="px-3 py-2 text-left font-medium">{m.llm_server_col_endpoint()}</th>
                      <th class="px-3 py-2 text-left font-medium">{m.llm_server_col_metrics()}</th>
                      <th class="px-3 py-2 text-right font-medium">{m.llm_server_col_waiting()}</th>
                      <th class="px-3 py-2 text-right font-medium">{m.llm_server_col_running()}</th>
                      <th class="px-3 py-2 text-right font-medium">{m.llm_server_col_kv_cache()}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each probe.endpoints as p (p.endpoint_id)}
                      <tr class="border-b border-(--border) last:border-0">
                        <td class="px-3 py-2"><Copyable value={p.metrics_url} /></td>
                        <td class="px-3 py-2 text-xs">
                          {#if p.answered}
                            <span class="text-(--success-text)">{m.llm_server_vllm_answering()}</span>
                          {:else}
                            <span class="text-(--warning-text)">{p.credential_presented ? m.llm_server_credential_presented({ reason: p.reason ?? '' }) : p.reason}</span>
                          {/if}
                        </td>
                        <td class="px-3 py-2 text-right font-mono">{p.waiting ?? '--'}</td>
                        <td class="px-3 py-2 text-right font-mono">{p.running ?? '--'}</td>
                        <td class="px-3 py-2 text-right font-mono text-xs">
                          {p.kv_capacity_tokens
                            ? m.llm_server_kv_share({ share: p.kv_usage != null ? formatShare(p.kv_usage, 1) : '--', tokens: formatNumber(p.kv_capacity_tokens) })
                            : p.kv_usage != null ? formatShare(p.kv_usage, 1) : '--'}
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}
          </div>

          {#if schedMode !== 'gateway' && endpointOverrides.length > 0}
            <Callout severity="warning" title={m.llm_server_own_limits()}>
              {endpointOverrides.length === 1 ? m.llm_server_own_limits_one() : m.llm_server_own_limits_other({ count: endpointOverrides.length })}
            </Callout>
          {/if}
          {#if schedMode === 'gateway' && (endpoints.length > 1 || endpointOverrides.length > 0 || probeEnginesDiffer)}
            <div class="card p-5 space-y-3">
              <div>
                <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_server_per_endpoint()}</h3>
                <p class="text-xs text-(--text-secondary) mt-1">{m.llm_server_per_endpoint_text()}</p>
              </div>
              <table class="w-full text-sm" data-qos-endpoint-overrides>
                <tbody>
                  {#each endpoints as e (e.id)}
                    {const own = $derived(probe?.endpoints.find((p) => p.endpoint_id === e.id)?.suggested_max_in_flight)}
                    <tr class="border-b border-(--border) last:border-0">
                      <td class="py-2 pr-3"><span class="font-mono text-xs">{e.url}</span></td>
                      <td class="py-2 px-3 text-xs text-(--text-secondary)">
                        {m.llm_server_own_values({
                          in_flight: e.max_in_flight ?? m.llm_server_server_value({ value: server?.max_in_flight ?? m.llm_server_no_limit() }),
                          queue: e.waiting_threshold ?? m.llm_server_server_value({ value: server?.waiting_threshold ?? m.llm_server_not_read() }),
                        })}
                        {#if own != null && own !== (e.max_in_flight ?? server?.max_in_flight)}
                          <span class="block mt-0.5" data-qos-endpoint-suggestion>
                            {m.llm_server_suggested({ count: own })}
                            <button class="ml-1 text-(--accent) hover:underline" onclick={() => openEdit(e, own)}>{m.llm_server_use_it()}</button>
                          </span>
                        {/if}
                      </td>
                      <td class="py-2 pl-3 text-right">
                        <button onclick={() => openEdit(e)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.common_edit()}</button>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}

          <FormError message={schedError} />
          <button
            onclick={saveScheduling}
            disabled={savingSched}
            class="btn-primary px-3 py-1.5"
            data-testid="save-scheduling"
          >
            {savingSched ? m.common_saving() : m.llm_server_qos_save()}
          </button>
        </fieldset>
      {/if}
    {/snippet}
  </TabbedPage>
{/if}

<Modal open={addOpen} title={m.llm_server_add_endpoint()} onclose={() => (addOpen = false)} maxWidth="max-w-lg">
  <div class="space-y-4">
    <FormField label="URL" for="endpoint-url">
      <TextInput id="endpoint-url" bind:value={addUrl} oninput={() => (addForce = false)} placeholder="http://vllm-2:8000" mono />
    </FormField>
    {#if addNeedsKey}
      <FormField label={m.llm_server_server_key()} for="endpoint-key" help={m.llm_server_server_key_help()}>
        <TextInput id="endpoint-key" type="password" bind:value={addKey} />
      </FormField>
    {/if}
    <FormField label={m.llm_server_weight()} for="endpoint-weight" help={m.llm_server_weight_help()}>
      <NumberInput id="endpoint-weight" bind:value={addWeight} min={1} max={1000} />
    </FormField>
    <button onclick={discover} disabled={previewing || !addUrl.trim()} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) disabled:opacity-50">
      {previewing ? m.llm_server_asking() : m.llm_server_discover()}
    </button>
    {#if preview}
      {#if preview.answered}
        <div class="text-xs text-(--text-secondary) space-y-1" data-testid="discover-preview">
          <p>{preview.models.length === 1 ? m.llm_server_lists_one() : m.llm_server_lists_other({ count: preview.models.length })}</p>
          <ul class="pl-4 list-disc">
            {#each preview.models as model, i (i)}
              <li><span class="font-mono">{model.upstream_model}</span> — {model.status === 'new' ? m.llm_server_status_new() : m.llm_server_status_matches()}</li>
            {/each}
          </ul>
          {#if preview.not_listed.length > 0}
            <p>{m.llm_server_does_not_list()} <span class="font-mono">{preview.not_listed.join(', ')}</span> — {m.llm_server_stay_on_others()}</p>
          {/if}
        </div>
      {:else}
        <Callout severity="info" title={m.llm_server_cannot_list()}>
          {m.llm_server_cannot_list_text({ reason: preview.reason ?? m.llm_server_no_answer() })}
        </Callout>
      {/if}
    {/if}
    <FormError message={addError} />
  </div>
  {#snippet footer()}
    <button onclick={() => (addOpen = false)} class="px-4 py-2 text-sm text-(--text-secondary)">{m.common_cancel()}</button>
    <button onclick={saveAdd} disabled={adding || !addUrl.trim()} class="btn-primary">
      {adding ? m.llm_server_adding() : addForce ? m.llm_server_save_anyway() : m.llm_server_add_endpoint()}
    </button>
  {/snippet}
</Modal>

<Modal open={editing !== null} title={m.llm_server_edit_endpoint()} onclose={() => (editing = null)} maxWidth="max-w-lg">
  <div class="space-y-4">
    <FormField label="URL" for="edit-endpoint-url" help={m.llm_server_edit_url_help()}>
      <TextInput id="edit-endpoint-url" bind:value={editUrl} oninput={() => (editForce = false)} mono />
    </FormField>
    {#if editNeedsKey}
      <FormField label={m.llm_server_server_key()} for="edit-endpoint-key" help={m.llm_server_server_key_help()}>
        <TextInput id="edit-endpoint-key" type="password" bind:value={editKey} />
      </FormField>
    {/if}
    <FormField label={m.llm_server_weight()} for="edit-endpoint-weight">
      <NumberInput id="edit-endpoint-weight" bind:value={editWeight} min={1} max={1000} />
    </FormField>
    <div class="grid grid-cols-2 gap-3">
      <FormField label={m.llm_server_requests_in_flight()} for="edit-endpoint-inflight" help={m.llm_server_empty_server_value()}>
        <NumberInput id="edit-endpoint-inflight" bind:value={editMaxInFlight} min={1} placeholder={server?.max_in_flight != null ? m.llm_server_server_value({ value: server.max_in_flight }) : m.llm_server_server_value_empty()} />
      </FormField>
      <FormField label={m.llm_server_engine_queue_allowed()} for="edit-endpoint-waiting" help={m.llm_server_empty_server_value()}>
        <NumberInput id="edit-endpoint-waiting" bind:value={editWaiting} min={0} placeholder={server?.waiting_threshold != null ? m.llm_server_server_value({ value: server.waiting_threshold }) : m.llm_server_server_value_empty()} />
      </FormField>
    </div>
    <FormError message={editError} />
  </div>
  {#snippet footer()}
    <button onclick={() => (editing = null)} class="px-4 py-2 text-sm text-(--text-secondary)">{m.common_cancel()}</button>
    <button onclick={saveEdit} disabled={saving || !editUrl.trim()} class="btn-primary">
      {saving ? m.common_saving() : editForce ? m.llm_server_save_anyway() : m.common_save()}
    </button>
  {/snippet}
</Modal>

<ConfirmDialog
  open={removing !== null}
  title={m.llm_server_remove_endpoint()}
  message={removing?.message ?? ''}
  confirmLabel={m.common_remove()}
  destructive
  onconfirm={confirmRemove}
  oncancel={() => (removing = null)}
/>

<ConfirmDialog
  open={deleteOpen}
  title={m.llm_server_delete()}
  message={[
    m.llm_server_delete_confirm({ name: server?.name ?? '--', endpoints: endpointCount(endpoints.length), models: modelCount(server?.model_count ?? 0) }),
    server?.byok ? m.llm_server_delete_byok() : '',
  ].filter(Boolean).join(' ')}
  confirmLabel={m.common_delete()}
  destructive
  onconfirm={deleteServer}
  oncancel={() => (deleteOpen = false)}
/>
