<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import { fromAction } from 'svelte/attachments';
  import { focusTrap } from '#lib/actions/focusTrap.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages, orphanedRoutesText, serverDeleteText } from '#lib/api-helpers.js';
  import { catalogPatch } from '#lib/catalog-patch.js';
  import type { ModelResponse, ServerResponse, ModelSyncResponse, DiscoveredModel, RemovedModelInfo, CatalogEntry, DownstreamProvider, DownstreamRoute } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  // Local interfaces (not in generated types — body shapes inferred by openapi-fetch)
  const tenantSlug = $derived(params.slug);

  type RoutePolicyRow = components['schemas']['RoutePolicyRow'];
  type PresetResponse = components['schemas']['PresetResponse'];
  type CachePreset = components['schemas']['CachePreset'];
  type ClientSlot = components['schemas']['ClientSlot'];
  import { formatTokens } from '#lib/formatters.js';
  import { syncStatus } from '#lib/sync-status.js';
  import { ratesToForm, formToRates, ratesSignature, ratesAreEmpty, formatRatesInline, type Rates, type RatesForm } from '#lib/rates.js';

  /** A priced-nothing list a new catalog entry starts from. Not `null`: the
   *  catalog owns its prices outright, so its editor is never in the inheriting
   *  state a `null` map would put it in. */
  const EMPTY_RATES: Rates = { currency: 'USD', units: {} };
  import { UPSTREAM_FORMATS } from '#lib/constants.js';
  import {
    PROVIDERS as PROVIDER_ICONS,
    PROVIDER_DEFAULTS,
    getProvider as getProviderIcon,
  } from '#lib/generated/providers.js';
  import { canAskForModels, canModelSync } from '#lib/server-form.js';
  import ServerWizard from '#lib/components/llm/ServerWizard.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import PresetEditor from '#lib/components/PresetEditor.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import ImpactModal from '#lib/components/ImpactModal.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { goto } from '$app/navigation';
  import { thref } from '#lib/tenant.js';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Spinner from '#lib/components/Spinner.svelte';
  import CapabilityInheritSelect from '#lib/components/CapabilityInheritSelect.svelte';
  import RatesEditor from '#lib/components/RatesEditor.svelte';
  import { type FieldSource } from '#lib/components/SourceBadge.svelte';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ChipMultiSelect from '#lib/components/forms/ChipMultiSelect.svelte';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import { SERVER_HEALTH, keptReason, serverHealthReason } from '#lib/endpoints.js';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import { usePagination, usePeriodicLoad, useTabState, type Pagination as PaginationState } from '#lib/hooks.svelte.js';
  import Pagination from '#lib/components/Pagination.svelte';
  import { pageStartFor } from '#lib/clientPaging.js';
  import { untrack } from 'svelte';
  import { useLoadView } from '#lib/loadView.svelte.js';
  import { toast } from '#lib/toast.svelte.js';

  const thrownText = (e: unknown) => (e instanceof Error ? e.message : String(e));
  const modelCountText = (count: number) => (count === 1 ? m.llm_count_models_one() : m.llm_count_models_other({ count }));
  const routeCountText = (count: number) => (count === 1 ? m.llm_count_routes_one() : m.llm_count_routes_other({ count }));

  /** A media type as a person reads it; the stored value stays the wire's. */
  function modelTypeLabel(type: string): string {
    switch (type) {
      case 'text': return m.llm_type_text();
      case 'embedding': return m.llm_type_embedding();
      case 'audio': return m.llm_type_audio();
      case 'image': return m.llm_type_image();
      case 'video': return m.llm_type_video();
      default: return type;
    }
  }

  function cacheModeLabel(mode: string): string {
    switch (mode) {
      case 'exact': return m.llm_cache_mode_exact();
      case 'semantic': return m.llm_cache_mode_semantic();
      case 'observe': return m.llm_cache_mode_observe();
      default: return mode;
    }
  }


  // Tab state
  type LlmTab = 'downstream' | 'upstream' | 'passthrough';
  const LLM_TABS = ['downstream', 'upstream', 'passthrough'] as const satisfies readonly LlmTab[];
  const tab = useTabState<LlmTab>(LLM_TABS, 'upstream');
  function switchLlmTab(next: LlmTab) {
    tab.current = next;
    if (next === 'downstream') loadDownstreamProviders();
    else if (next === 'passthrough') {
      loadDownstreamProviders();
      loadConfig();
    } else if (next === 'upstream') {
      loadConfig();
      loadCatalog();
    }
  }

  // Downstream providers state
  let downstreamProviders = $state<DownstreamProvider[]>([]);
  let downstreamLoading = $state(true);
  // The skeleton on a first load or a new scope only: a refresh keeps what
  // is shown (`#lib/loadView.js`), so an auto-refresh tick never blanks it.
  const downstreamView = useLoadView(() => downstreamLoading);
  let allProviderRoutes = $state<Record<string, DownstreamRoute[]>>({});
  let collisions = $state<components['schemas']['AliasCollision'][]>([]);
  let showNewProvider = $state(false);
  let newProviderName = $state('');
  let newProviderDesc = $state('');
  let newProviderIcon = $state('');
  let creatingProvider = $state(false);
  let editingProviderId = $state<string | null>(null);
  let editProviderName = $state('');
  let editProviderDesc = $state('');
  let editProviderIcon = $state('');
  let savingProvider = $state(false);
  let showRouteModal = $state(false);
  let routeProviderId = $state<string | null>(null);
  let routeAlias = $state('');
  let routeServerId = $state('');
  let routeModel = $state('');
  let routePriority = $state(0);
  let routeWeight = $state(1);
  let routeClientCw = $state<number | undefined>(undefined);
  // Invocation preset binding ('' = the model's default preset). Capabilities,
  // window, protocol, type and healing are upstream-model truth — not editable
  // on the route, which is a pure pointer to a (model, preset) pair.
  let routePresetId = $state('');
  // Presets of the currently selected route model (loaded when the model changes).
  let routePresets = $state<PresetResponse[]>([]);
  // Response-cache preset binding ('' = the alias is uncached). The knobs live on
  // the named preset (Settings → Response cache), so the route side is one picker.
  let routeCachePresetId = $state('');
  let cachePresets = $state<CachePreset[]>([]);
  /** The tenant's priority classes, for the route modal's restriction picker. */
  let qosClasses = $state<{ id: string; name: string }[]>([]);
  /** Classes this target accepts. Empty = every class, which is the default. */
  let routeQosClassIds = $state<string[]>([]);
  // The client model slots the route fills (one route may fill both).
  let routeClientSlots = $state<ClientSlot[]>([]);
  // The slots the route held when the form opened: a save sends them only
  // when the admin changed them, so it never takes back a slot another admin
  // moved meanwhile.
  let routeClientSlotsOpened = $state<ClientSlot[]>([]);
  const CLIENT_SLOTS: { value: ClientSlot; label: string }[] = [
    // i18n-ok: the slots' own names, the ones the badges and the client configs use
    { value: 'fast', label: 'Fast' },
    // i18n-ok: a slot's own name
    { value: 'plan', label: 'Plan' },
  ];
  const sameSlots = (a: ClientSlot[], b: ClientSlot[]) =>
    a.length === b.length && a.every((s) => b.includes(s));
  // Per chosen slot, the alias that holds it in this downstream today — named
  // so the admin sees what moves. Another target of the alias being edited is
  // the same alias to every client, so it is not a holder that loses anything.
  const slotHolders = $derived.by(() => {
    if (!routeProviderId) return [];
    const routes = allProviderRoutes[routeProviderId] ?? [];
    return routeClientSlots.flatMap((slot) => {
      const holder = routes.find(
        (r) => (r.client_slots ?? []).includes(slot) && r.id !== editingRouteId && r.alias !== routeAlias,
      );
      return holder ? [{ slot, alias: holder.alias }] : [];
    });
  });
  // Whether the tenant has an embedding model configured. A Semantic preset
  // without one silently degrades to word-for-word matching, and the route
  // editor is where that choice is made — so say it here, not only in Settings.
  // Observe is included: it scores by meaning too, so without an embedding model
  // it stops producing the tuning signal it exists for. Defaults to configured so
  // a slow or failed settings load never invents a warning.
  let embeddingAliasConfigured = $state(true);
  const semanticNeedsEmbedding = $derived(
    !embeddingAliasConfigured &&
      ['semantic', 'observe'].includes(
        cachePresets.find((p) => p.id === routeCachePresetId)?.mode ?? '',
      ),
  );
  // ── Model presets management (Upstream tab) ──
  let showPresetsModal = $state(false);
  let presetsModel = $state<ModelResponse | null>(null);
  let presetsList = $state<PresetResponse[]>([]);
  let presetsLoading = $state(false);
  let showPresetForm = $state(false);
  // The preset the editor is open on (`null` with the form shown: a new one).
  let editingPreset = $state<PresetResponse | null>(null);
  // Comma-separated; parsed into a string[] at save time.
  let routeTags = $state('');
  let routeDefaultForTags = $state('');
  let savingRoute = $state(false);
  let editingRouteId = $state<string | null>(null);
  let providerError = $state('');
  let routeError = $state('');
  // Set when a save hits a default-tag conflict: the backend's message naming
  // the route that currently owns the default. Shown with a confirm to reassign.
  let routeConflictMsg = $state('');

  // Impact modal state
  let impactModal = $state<{ open: boolean; title: string; message: string; affectedKeys: number; affectedUsers: number; confirmLabel: string; onconfirm: () => void }>({
    open: false, title: '', message: '', affectedKeys: 0, affectedUsers: 0, confirmLabel: m.common_delete(), onconfirm: () => {},
  });

  // Passthrough route policies state
  let passthroughPolicies = $state<Record<string, RoutePolicyRow[]>>({});
  let passthroughExpanded = $state<Set<string>>(new Set());
  let passthroughLoading = $state<Record<string, boolean>>({});
  let passthroughNewPath = $state<Record<string, string>>({});
  let passthroughShowAdd = $state<Set<string>>(new Set());
  let passthroughError = $state<Record<string, string>>({});

  // Filter state
  let downstreamFilter = $state('');
  let upstreamFilter = $state('');

  // Pass-through (BYOK) providers live on their own tab, on or off; the
  // Downstream and Upstream tabs list only the key-managed entries.
  let visibleDownstreamProviders = $derived(downstreamProviders.filter((p) => !p.byok));
  let passthroughProviders = $derived(downstreamProviders.filter((p) => p.byok));

  // Downstream: filter providers by name/description/route alias/upstream model
  let filteredDownstreamProviders = $derived.by(() => {
    const q = downstreamFilter.toLowerCase().trim();
    if (!q) return visibleDownstreamProviders;
    return visibleDownstreamProviders.filter((p) => {
      if (p.name.toLowerCase().includes(q) || (p.description ?? '').toLowerCase().includes(q)) return true;
      const routes = allProviderRoutes[p.id] ?? [];
      return routes.some((r) => (r.alias ?? '').toLowerCase().includes(q) || (r.upstream_model ?? '').toLowerCase().includes(q));
    });
  });
  let downstreamFilterInfo = $derived.by(() => {
    const q = downstreamFilter.trim();
    if (!q) return '';
    const shown = filteredDownstreamProviders.length;
    const total = visibleDownstreamProviders.length;
    return m.llm_shown_of({ shown, total: total === 1 ? m.llm_count_providers_one() : m.llm_count_providers_other({ count: total }) });
  });

  // Upstream: the operator's own servers; pass-through servers are on the
  // Pass-through tab.
  let orderedServers = $derived.by(() => servers.filter((s) => !s.byok));

  // Upstream: filter servers and models by name/provider/model. The query as
  // every upstream list matches it — and the scope a list's page is kept under.
  let upstreamQuery = $derived(upstreamFilter.toLowerCase().trim());
  let filteredServers = $derived.by(() => {
    const q = upstreamQuery;
    if (!q) return orderedServers;
    return orderedServers.filter((s) => {
      if (s.name.toLowerCase().includes(q) || s.provider.toLowerCase().includes(q)) return true;
      const models = allModels.filter((m) => m.server_id === s.id);
      return models.some((m) => m.upstream_model.toLowerCase().includes(q) || (m.model_type ?? '').toLowerCase().includes(q));
    });
  });
  let upstreamFilterInfo = $derived.by(() => {
    const q = upstreamFilter.trim().toLowerCase();
    if (!q) return '';
    const shown = filteredServers.length;
    const total = orderedServers.length;
    const matchingModels = allModels.filter((m) => m.upstream_model.toLowerCase().includes(q) || (m.model_type ?? '').toLowerCase().includes(q)).length;
    const catalogMatches = filteredCatalog.length;
    const parts = [m.llm_shown_of({ shown, total: total === 1 ? m.llm_count_servers_one() : m.llm_count_servers_other({ count: total }) })];
    if (matchingModels > 0) parts.push(modelCountText(matchingModels));
    if (catalogMatches > 0 && catalogMatches < catalog.length) parts.push(m.llm_count_catalog({ count: catalogMatches }));
    return parts.join(', ');
  });
  function modelMatchesUpstreamFilter(model: ModelResponse): boolean {
    const q = upstreamQuery;
    if (!q) return true;
    return model.upstream_model.toLowerCase().includes(q) || (model.model_type ?? '').toLowerCase().includes(q);
  }
  /** What a `client:role` badge of an alias says. */
  function clientModelTitle(use: DownstreamRoute['client_models'][number]): string {
    return use.client === '*'
      ? m.llm_client_model_all({ role: use.role })
      : m.llm_client_model_one({ role: use.role, client: use.client });
  }

  function routeMatchesDownstreamFilter(route: DownstreamRoute): boolean {
    const q = downstreamFilter.toLowerCase().trim();
    if (!q) return true;
    return (route.alias ?? '').toLowerCase().includes(q) || (route.upstream_model ?? '').toLowerCase().includes(q);
  }

  // Auto-expand all matching downstream providers when filter changes
  let expandedProviderIds = $state<Set<string>>(new Set());
  // Pass-through cards expand on their own: the Downstream filter never
  // collapses or opens them.
  let expandedPassthroughIds = $state<Set<string>>(new Set());
  function togglePassthroughCard(id: string) {
    const next = new Set(expandedPassthroughIds);
    if (next.has(id)) next.delete(id); else next.add(id);
    expandedPassthroughIds = next;
  }
  let prevDownstreamFilter = '';
  $effect(() => {
    const q = downstreamFilter.trim();
    if (q && q !== prevDownstreamFilter) {
      expandedProviderIds = new Set(filteredDownstreamProviders.map((p) => p.id));
    } else if (!q && prevDownstreamFilter) {
      expandedProviderIds = new Set();
    }
    prevDownstreamFilter = q;
  });

  // Auto-expand servers with matching models when upstream filter is active
  let prevUpstreamFilter = '';
  $effect(() => {
    const q = upstreamFilter.trim();
    if (q && q !== prevUpstreamFilter) {
      const toExpand = new Set(expandedServers);
      for (const s of filteredServers) {
        if ((filteredModelsByServer[s.id] ?? []).length > 0) toExpand.add(s.id);
      }
      expandedServers = toExpand;
    }
    prevUpstreamFilter = q;
  });

  function formatUpstreamApiFormat(f: string | null | undefined): string {
    // i18n-ok: protocol names
    if (!f) return 'Chat';
    // i18n-ok: protocol names
    return f === 'chat_completions' ? 'Chat' : f === 'responses' ? 'Responses' : f === 'anthropic_messages' ? 'Anthropic' : f === 'google_gemini' ? 'Gemini' : f === 'systemone' ? m.llm_format_decision() : f;
  }

  const MODEL_TYPES = ['text', 'embedding', 'audio', 'image', 'video'] as const;

  // Tri-state capability helpers
  function boolToTriState(v: boolean | null | undefined): string {
    if (v === true) return 'true';
    if (v === false) return 'false';
    return '';
  }

  // Capabilities collapsible state for model modal
  let modelCapabilitiesOpen = $state(false);
  let modelPricingOpen = $state(false);

  function modelTypeBadgeClass(mt: string | null | undefined): string {
    switch (mt) {
      case 'embedding': return 'bg-(--tag-blue-bg) text-(--tag-blue-text)';
      case 'audio':     return 'bg-(--success-bg) text-(--success)';
      case 'image':     return 'bg-(--tag-violet-bg) text-(--tag-violet-text)';
      case 'video':     return 'bg-(--tag-indigo-bg) text-(--tag-indigo-text)';
      default:          return 'bg-(--text-secondary)/10 text-(--text-secondary)';
    }
  }

  // Servers + Models state
  let servers = $state<ServerResponse[]>([]);
  const modelServer = $derived(servers.find((s) => s.id === modelModalServerId));
  const modelServerFormat = $derived(UPSTREAM_FORMATS.find((f) => f.value === modelServer?.upstream_api_format)?.label ?? '');
  const serverOf = (p: DownstreamProvider) => servers.find((s) => s.id === p.upstream_server_id) ?? null;
  // The route destinations: the operator's own servers. A pass-through server
  // holds no key, so it is never where a route (or an override) sends traffic.
  // An existing route already on one keeps it listed for the whole edit, so
  // picking another server and back never loses it.
  let routeOpenedServerId = $state('');
  let routeDestinationServers = $derived(servers.filter((s) => !s.byok || s.id === routeOpenedServerId));
  // A pass-through override whose destination holds no key forwards the
  // member's own provider credential to it — said in the modal before saving.
  let routeIsOverride = $derived(downstreamProviders.find((p) => p.id === routeProviderId)?.byok ?? false);
  let routeDestinationKeyless = $derived(
    routeIsOverride && !!routeServerId && servers.find((s) => s.id === routeServerId)?.has_credential === false,
  );
  let allModels = $state<ModelResponse[]>([]);
  let configLoading = $state(true);
  // The skeleton on a first load or a new scope only: a refresh keeps what
  // is shown (`#lib/loadView.js`), so an auto-refresh tick never blanks it.
  const configView = useLoadView(() => configLoading);
  let expandedServers = $state<Set<string>>(new Set());

  // Adding a server is a guided flow of its own; EDITING one happens on that
  // server's page, where its endpoints, models and scheduling already live.
  let showWizard = $state(false);

  // Sync modal
  let showSyncModal = $state(false);
  let syncServerId = $state<string | null>(null);
  let syncServerName = $state('');
  let syncLoading = $state(false);
  let syncResult = $state<ModelSyncResponse | null>(null);
  let syncError = $state('');
  let syncSelectedNew = $state<Set<string>>(new Set());
  let syncSelectedRemoved = $state<Set<string>>(new Set());
  let syncApplying = $state(false);

  // Model modal
  let showModelModal = $state(false);
  let editingModelData = $state<ModelResponse | null>(null);
  let modelModalServerId = $state<string | null>(null);
  // Capabilities are tri-state ('' = inherit from catalog, 'true'/'false' =
  // override) so an inherited field stays inherited instead of being frozen.
  let modelModalForm = $state({
    upstream_model: '',
    context_window: undefined as number | undefined,
    max_output_tokens: undefined as number | undefined,
    // '' = the server's.
    upstream_api_format: '' as string,
    model_type: '' as string,
    enabled: true,
    // Explicit catalog link to inherit from (undefined = auto-match by name).
    catalog_model_id: undefined as string | undefined,
    supports_vision: '' as string,
    supports_reasoning: '' as string,
    supports_function_calling: '' as string,
    supports_caching: '' as string,
    supports_audio_input: '' as string,
    supports_audio_output: '' as string,
    supports_video_input: '' as string,
    supports_pdf_input: '' as string,
    supports_response_schema: '' as string,
    supports_system_messages: '' as string,
    // Self-healing override ('' = inherit tenant setting, 'true'/'false' = force).
    healing_enabled: '' as string,
  });
  // The price list is edited as one atom, so it sits beside the field-wise form
  // rather than inside it: a rate map is one provider's quote in one currency,
  // inherited or overridden whole.
  let modelRates = $state<RatesForm>(ratesToForm(null));
  let modelRatesOrig = $state('inherit');
  let modelError = $state('');
  let savingModel = $state(false);
  // The catalog entry the editor is inheriting from (link or auto-match), for
  // the picker's current-selection display.
  let selectedCatalog = $state<PickerItem | null>(null);
  // Snapshot of the inheritable fields as loaded (edit mode), so a save sends an
  // override only for fields the operator actually changed — leaving an untouched
  // synced/inherited value exactly as it was instead of re-pinning it.
  let modelOrig = $state<Record<string, string | number | undefined>>({});

  // Catalog state
  let catalog = $state<CatalogEntry[]>([]);
  let catalogLoading = $state(true);
  // The skeleton on a first load or a new scope only: a refresh keeps what
  // is shown (`#lib/loadView.js`), so an auto-refresh tick never blanks it.
  const catalogView = useLoadView(() => catalogLoading);
  let showCatalogModal = $state(false);
  let editingCatalogData = $state<CatalogEntry | null>(null);
  let catalogModalForm = $state({
    // '' = a global entry (every server); a server id scopes the entry to that
    // one server, which outranks the global row when a model on it resolves.
    server_id: '' as string,
    provider: 'openai',
    model: '',
    model_type: '' as string,
    context_window: undefined as number | undefined,
    max_output_tokens: undefined as number | undefined,
    output_vector_size: undefined as number | undefined,
    supports_vision: false,
    supports_reasoning: false,
    supports_function_calling: false,
    supports_caching: false,
    supports_audio_input: false,
    supports_audio_output: false,
    supports_video_input: false,
    supports_pdf_input: false,
    supports_response_schema: false,
    supports_system_messages: false,
  });
  // The catalog is the root of the pricing ladder — it inherits from nothing, so
  // its price list is always the entry's own and the editor runs with the
  // inherit toggle hidden.
  let catalogRates = $state<RatesForm>(ratesToForm(EMPTY_RATES));
  let catalogError = $state('');
  let filteredCatalog = $derived.by(() => {
    const q = upstreamQuery;
    if (!q) return catalog;
    return catalog.filter(e => e.model.toLowerCase().includes(q)
      || e.provider.toLowerCase().includes(q)
      || (e.server_name ?? '').toLowerCase().includes(q));
  });
  // The catalog and each server's models are loaded whole (the filter searches
  // all of them) but rendered a page at a time: the seeded catalog alone is over
  // a thousand entries, as is a server synced from a large upstream, and a table
  // of all of them holds the tab for seconds on its first layout — a sidebar
  // click made meanwhile waits on it.
  const LIST_PAGE_SIZE = 50;
  const catalogPager = usePagination({
    limit: LIST_PAGE_SIZE,
    list: { count: () => filteredCatalog.length },
  });
  let catalogPageRows = $derived(
    filteredCatalog.slice(catalogPager.offset, catalogPager.offset + catalogPager.limit),
  );
  // After a save, the page that holds the entry just created or edited — it may
  // sort onto any page. An entry not read back yet (a refresh's older read
  // landed instead) is shown once a later read has it; one the filter hides
  // leaves the page as it is.
  let pendingCatalogEntry: string | null = null;
  function showCatalogEntry(id: string | null) {
    pendingCatalogEntry = null;
    if (!id) return;
    const index = filteredCatalog.findIndex((e) => e.id === id);
    if (index >= 0) catalogPager.offset = pageStartFor(index, catalogPager.limit);
    else if (!catalog.some((e) => e.id === id)) pendingCatalogEntry = id;
  }
  // One pager per server, made where the server list is set (never during
  // render) — `setServers` is the only writer of `servers` — so a rendered
  // server always has one: a server's pager survives a reload, a removed
  // server's goes with it.
  let modelPagers = $state.raw(new Map<string, PaginationState>());
  function setServers(list: ServerResponse[]) {
    const next = new Map<string, PaginationState>();
    for (const { id } of list) {
      next.set(
        id,
        modelPagers.get(id) ??
          usePagination({
            limit: LIST_PAGE_SIZE,
            list: { count: () => (filteredModelsByServer[id] ?? []).length },
          }),
      );
    }
    modelPagers = next;
    servers = list;
  }
  // A new filter (as normalised for matching) starts every list at page 1 —
  // before the frame renders, so no stale page is ever painted.
  $effect.pre(() => {
    void upstreamQuery;
    untrack(() => {
      catalogPager.reset();
      for (const pager of modelPagers.values()) pager.reset();
    });
  });

  // Delete confirmation
  let deleteTarget = $state<{ type: 'server' | 'model' | 'catalog'; id: string; label: string; serverId?: string } | null>(null);
  let deleting = $state(false);

  // Bulk model enable/disable (per-server)
  let bulkModelConfirm = $state<{ serverId: string; serverName: string; modelCount: number } | null>(null);
  let bulkModelUpdating = $state(false);
  let bulkModelError = $state('');

  // Catalog bulk actions
  let catalogBulkAction = $state<'remove-seeded' | 'reset' | null>(null);
  let catalogBulkLoading = $state(false);
  let catalogBulkError = $state('');
  let seededCount = $derived(catalog.filter(e => e.is_builtin).length);

  // Grouped models by server
  let modelsByServer = $derived(
    allModels.reduce((acc: Record<string, ModelResponse[]>, m: ModelResponse) => {
      const sid = m.server_id || 'unknown';
      if (!acc[sid]) acc[sid] = [];
      acc[sid].push(m);
      return acc;
    }, {} as Record<string, ModelResponse[]>)
  );
  // Each server's models the upstream filter keeps — the list its table pages.
  let filteredModelsByServer = $derived.by(() => {
    if (!upstreamQuery) return modelsByServer;
    const out: Record<string, ModelResponse[]> = {};
    for (const [sid, models] of Object.entries(modelsByServer)) {
      out[sid] = models.filter((m) => modelMatchesUpstreamFilter(m));
    }
    return out;
  });

  usePeriodicLoad(
    async () => { await Promise.all([loadConfig(), loadCatalog(), loadDownstreamProviders(), loadCachePresets()]); },
  );

  // Only the latest read lands: a refresh read before a save must not put the
  // old state back after the save's own re-read.
  let downstreamGen = 0;
  async function loadDownstreamProviders() {
    const gen = ++downstreamGen;
    downstreamLoading = true;
    try {
      const providers = await fetchAllPages<DownstreamProvider>((offset, limit) =>
        adminApi.GET('/api/v1/admin/downstream-providers', { params: { query: { offset, limit } } }));
      // Pre-fetch the routes of every provider holding at least one route, for the filter
      // search and the expanded cards; one with none needs no read.
      const routeResults = await Promise.all(
        providers.filter((p) => p.route_count > 0).map(async (p) => {
          const { data: detail } = await adminApi.GET('/api/v1/admin/downstream-providers/{id}', { params: { path: { id: p.id } } });
          return [p.id, detail?.routes ?? []] as const;
        })
      );
      const { data: col } = await adminApi.GET('/api/v1/admin/downstream-routes/collisions');
      if (gen !== downstreamGen) return;
      downstreamProviders = providers;
      allProviderRoutes = Object.fromEntries(routeResults);
      collisions = col?.collisions ?? [];
    } catch (e) {
      if (gen === downstreamGen) toast.error(extractError(e));
    } finally {
      if (gen === downstreamGen) downstreamLoading = false;
    }
  }

  function toggleProvider(id: string) {
    const next = new Set(expandedProviderIds);
    if (next.has(id)) next.delete(id); else next.add(id);
    expandedProviderIds = next;
  }

  async function handleCreateProvider() {
    if (!newProviderName.trim()) return;
    creatingProvider = true;
    providerError = '';
    try {
      const { error: err } = await adminApi.POST('/api/v1/admin/downstream-providers', { body: { name: newProviderName.trim(), description: newProviderDesc.trim() || undefined, icon: newProviderIcon || undefined } });
      if (err) { providerError = extractError(err, m.llm_provider_create_failed()); creatingProvider = false; return; }
      newProviderName = '';
      newProviderDesc = '';
      newProviderIcon = '';
      showNewProvider = false;
      await loadDownstreamProviders();
    } catch (e) {
      providerError = thrownText(e);
    } finally {
      creatingProvider = false;
    }
  }

  async function handleDeleteProvider(id: string) {
    const provider = downstreamProviders.find((p: DownstreamProvider) => p.id === id);
    const routeCount = provider?.route_count ?? 0;
    const { data: impact } = await adminApi.DELETE('/api/v1/admin/downstream-providers/{id}', { params: { path: { id }, query: { dry_run: true } } });
    impactModal = {
      open: true,
      title: m.llm_provider_delete_title(),
      message: m.llm_provider_delete_confirm({ name: provider?.name ?? id, routes: routeCountText(routeCount) }),
      affectedKeys: impact?.affected_keys ?? 0,
      affectedUsers: impact?.affected_users ?? 0,
      confirmLabel: m.common_delete(),
      onconfirm: async () => {
        impactModal.open = false;
        providerError = '';
        try {
          const { error: err } = await adminApi.DELETE('/api/v1/admin/downstream-providers/{id}', { params: { path: { id } } });
          if (err) { providerError = extractError(err, m.llm_provider_delete_failed()); return; }
          const next = new Set(expandedProviderIds);
          next.delete(id);
          expandedProviderIds = next;
          // A pass-through's provider takes its server with it.
          await Promise.all([loadDownstreamProviders(), loadConfig()]);
        } catch (e) {
          providerError = thrownText(e);
        }
      },
    };
  }

  /** Delete a pass-through: its provider and keyless server go together, with
   *  their overrides and grants, and the keys bound to it are revoked. The
   *  confirm shows the server delete's own preview — the delete rolled back —
   *  so what it says is what the delete does. */
  async function deletePassThroughUnit(provider: DownstreamProvider, server: ServerResponse | null) {
    if (!server) { await handleDeleteProvider(provider.id); return; }
    const { data: preview, error: previewErr } = await adminApi.DELETE('/api/v1/admin/servers/{id}', {
      params: { path: { id: server.id }, query: { dry_run: true } },
    });
    if (previewErr || !preview) { toast.error(extractError(previewErr, m.llm_passthrough_cannot_delete())); return; }
    impactModal = {
      open: true,
      title: m.llm_passthrough_delete_title(),
      message: [
        m.llm_passthrough_delete_confirm({
          name: provider.name,
          overrides: preview.impact?.overrides_removed ?? 0,
          workspaces: preview.impact?.workspaces_ungranted ?? 0,
        }),
        orphanedRoutesText(preview),
      ].filter(Boolean).join(' '),
      affectedKeys: preview.impact?.keys_revoked ?? 0,
      affectedUsers: 0,
      confirmLabel: m.common_delete(),
      onconfirm: async () => {
        impactModal.open = false;
        const { data, error: err } = await adminApi.DELETE('/api/v1/admin/servers/{id}', { params: { path: { id: server.id } } });
        if (err) { toast.error(extractError(err, m.llm_passthrough_delete_failed())); return; }
        const left = serverDeleteText(data);
        if (left.orphaned) toast.warning(m.llm_server_routes_orphaned(), left.text);
        else toast.success(m.llm_passthrough_deleted(), left.text);
        const next = new Set(expandedPassthroughIds);
        next.delete(provider.id);
        expandedPassthroughIds = next;
        await Promise.all([loadDownstreamProviders(), loadConfig()]);
      },
    };
  }

  function openEditProvider(provider: DownstreamProvider) {
    editingProviderId = provider.id;
    editProviderName = provider.name;
    editProviderDesc = provider.description || '';
    editProviderIcon = provider.icon || '';
  }

  async function handleSaveProvider() {
    if (!editingProviderId || !editProviderName.trim()) return;
    savingProvider = true;
    providerError = '';
    try {
      const { error: err } = await adminApi.PUT('/api/v1/admin/downstream-providers/{id}', {
        params: { path: { id: editingProviderId } },
        body: {
          name: editProviderName.trim(),
          description: editProviderDesc.trim() || null,
          icon: editProviderIcon || null,
        },
      });
      if (err) { providerError = extractError(err, m.llm_provider_update_failed()); savingProvider = false; return; }
      editingProviderId = null;
      await loadDownstreamProviders();
    } catch (e) {
      providerError = thrownText(e);
    } finally {
      savingProvider = false;
    }
  }

  function openAddRoute(providerId: string) {
    routeProviderId = providerId;
    editingRouteId = null;
    routeAlias = '';
    routeServerId = '';
    routeOpenedServerId = '';
    routeModel = '';
    routePriority = 0;
    routeWeight = 1;
    routeClientCw = undefined;
    routePresetId = '';
    routePresets = [];
    routeCachePresetId = '';
    routeQosClassIds = [];
    // Every route is offered to all clients by default; the operator narrows
    // this or sets the per-downstream default by adding `*` to Default For Tags.
    routeTags = '*';
    routeDefaultForTags = '';
    routeClientSlots = [];
    routeClientSlotsOpened = [];
    routeConflictMsg = '';
    showRouteModal = true;
  }

  function openEditRoute(providerId: string, route: DownstreamRoute) {
    routeProviderId = providerId;
    editingRouteId = route.id;
    routeAlias = route.alias || '';
    routeServerId = route.server_id || '';
    routeOpenedServerId = routeServerId;
    routeModel = route.model_id || '';
    routePriority = route.priority ?? 0;
    routeWeight = route.weight ?? 1;
    routeClientCw = route.client_context_window ?? undefined;
    routePresetId = route.preset_id || '';
    routePresets = [];
    routeCachePresetId = route.cache_preset_id || '';
    routeQosClassIds = [...(route.qos_class_ids ?? [])];
    if (route.model_id) void loadRoutePresets(route.model_id);
    routeTags = (route.tags ?? []).join(', ');
    routeDefaultForTags = (route.default_for_tags ?? []).join(', ');
    routeClientSlots = [...(route.client_slots ?? [])];
    routeClientSlotsOpened = [...routeClientSlots];
    routeConflictMsg = '';
    showRouteModal = true;
  }

  // Tenant cache presets for the route modal's cache picker. Tenant-scoped and
  // small, so it loads once with the page rather than per model.
  async function loadCachePresets() {
    const { data } = await adminApi.GET('/api/v1/admin/cache-presets', {});
    cachePresets = data?.items ?? [];
    const { data: qos } = await adminApi.GET('/api/v1/admin/qos-classes', {});
    qosClasses = (qos?.items ?? []).map((c) => ({ id: c.id, name: c.name }));
    // Only a successful read may clear the flag — a transient failure must not
    // warn that an embedding model is missing on a tenant that has one.
    const { data: settings, error: settingsErr } = await adminApi.GET(
      '/api/v1/admin/settings/cache',
    );
    if (!settingsErr) embeddingAliasConfigured = !!settings?.embedding_alias;
  }

  // Drop every cached response for this alias across the fleet. Non-destructive
  // — the worst case is a recomputation — so no confirmation step.
  async function handleFlushRouteCache(providerId: string, routeId: string) {
    const { error: err } = await adminApi.POST(
      '/api/v1/admin/downstream-providers/{id}/routes/{route_id}/actions/flush-cache',
      { params: { path: { id: providerId, route_id: routeId } } },
    );
    if (err) {
      toast.error(extractError(err, m.llm_cache_flush_failed()));
      return;
    }
    toast.success(m.llm_cache_flushed());
  }

  // Load the selected model's presets for the route modal's preset picker.
  async function loadRoutePresets(modelId: string) {
    const { data } = await adminApi.GET('/api/v1/admin/upstream-models/{model_id}/presets', {
      params: { path: { model_id: modelId } },
    });
    routePresets = data?.items ?? [];
  }

  // ── Model presets management ──
  async function openPresetsModal(model: ModelResponse) {
    presetsModel = model;
    showPresetsModal = true;
    showPresetForm = false;
    editingPreset = null;
    await loadPresets();
  }

  async function loadPresets() {
    if (!presetsModel) return;
    presetsLoading = true;
    const { data } = await adminApi.GET('/api/v1/admin/upstream-models/{model_id}/presets', {
      params: { path: { model_id: presetsModel.id } },
    });
    presetsList = data?.items ?? [];
    presetsLoading = false;
  }

  function postureSummary(preset: PresetResponse): string {
    switch (preset.client_posture) {
      case 'enforced': return m.llm_preset_posture_enforced();
      case 'listed': return m.llm_posture_listed({ params: preset.client_params.join(', ') });
      case 'all': return m.llm_posture_all();
    }
  }

  function openAddPreset() {
    editingPreset = null;
    showPresetForm = true;
  }

  function openEditPreset(preset: PresetResponse) {
    editingPreset = preset;
    showPresetForm = true;
  }

  async function presetSaved() {
    showPresetForm = false;
    editingPreset = null;
    await loadPresets();
    toast.success(m.llm_preset_saved());
  }

  async function setDefaultPreset(preset: PresetResponse) {
    if (!presetsModel || preset.is_default) return;
    const { error: err } = await adminApi.POST('/api/v1/admin/upstream-models/{model_id}/presets/{preset_id}/actions/set-default', {
      params: { path: { model_id: presetsModel.id, preset_id: preset.id } },
    });
    if (err) { toast.error(extractError(err, m.llm_preset_default_failed())); return; }
    await loadPresets();
    toast.success(m.llm_preset_default_set({ name: preset.name }));
  }

  async function deletePreset(preset: PresetResponse) {
    if (!presetsModel) return;
    const { error: err } = await adminApi.DELETE('/api/v1/admin/upstream-models/{model_id}/presets/{preset_id}', {
      params: { path: { model_id: presetsModel.id, preset_id: preset.id } },
    });
    if (err) { toast.error(extractError(err, m.llm_preset_delete_failed())); return; }
    await loadPresets();
    toast.success(m.llm_preset_deleted());
  }

  // Short human summary of a preset's set fields for the list row — flattens the
  // Gemini generationConfig group and renders scalar fields as `key=value`.
  function presetSummary(settings: unknown): string {
    if (!settings || typeof settings !== 'object') return m.llm_preset_empty();
    const parts: string[] = [];
    const walk = (obj: Record<string, unknown>) => {
      for (const [k, v] of Object.entries(obj)) {
        if (v && typeof v === 'object' && !Array.isArray(v)) walk(v as Record<string, unknown>);
        else if (Array.isArray(v)) parts.push(`${k}=[${v.length}]`);
        else parts.push(`${k}=${String(v)}`);
      }
    };
    walk(settings as Record<string, unknown>);
    return parts.length ? parts.join(' · ') : m.llm_preset_empty();
  }

  async function handleSaveRoute(reassign = false) {
    if (!routeProviderId) return;
    savingRoute = true;
    routeError = '';
    if (!reassign) routeConflictMsg = '';
    // A route points at a model: an edit never saves without one (the edit's
    // PATCH would read an absent model as "unchanged" and keep the old one).
    if (!routeModel) {
      routeError = m.llm_route_pick();
      savingRoute = false;
      return;
    }
    try {
      const parseTags = (s: string): string[] =>
        s.split(',').map((t) => t.trim()).filter((t) => t.length > 0);
      const tags = parseTags(routeTags);
      const defaultForTags = parseTags(routeDefaultForTags);
      const orphan = defaultForTags.find((t) => !tags.includes(t));
      if (orphan) {
        routeError = m.llm_route_tag_orphan({ tag: orphan });
        savingRoute = false;
        return;
      }
      if (editingRouteId) {
        const { error: err } = await adminApi.PATCH('/api/v1/admin/downstream-providers/{id}/routes/{route_id}', {
          params: { path: { id: routeProviderId, route_id: editingRouteId } },
          body: {
            alias: routeAlias || undefined,
            model_id: routeModel || undefined,
            // Tri-state: '' selects the model's default preset (reset to NULL);
            // a uuid binds that preset.
            preset_id: routePresetId || null,
            // Tri-state, same shape: '' clears the binding (stop caching).
            cache_preset_id: routeCachePresetId || null,
            qos_class_ids: routeQosClassIds,
            priority: routePriority,
            weight: routeWeight,
            client_context_window: routeClientCw || null,
            tags,
            default_for_tags: defaultForTags,
            reassign_default_tags: reassign,
            // Absent = unchanged; a list replaces the route's slots.
            ...(sameSlots(routeClientSlots, routeClientSlotsOpened) ? {} : { client_slots: routeClientSlots }),
          },
        });
        if (err) {
          if (extractErrorCode(err) === 'route_default_tag_conflict') {
            routeConflictMsg = extractError(err, m.llm_route_default_taken());
            savingRoute = false;
            return;
          }
          routeError = extractError(err, m.llm_route_update_failed()); savingRoute = false; return;
        }
      } else {
        const { error: err } = await adminApi.POST('/api/v1/admin/downstream-providers/{id}/routes', {
          params: { path: { id: routeProviderId } },
          body: {
            alias: routeAlias,
            model_id: routeModel,
            preset_id: routePresetId || undefined,
            cache_preset_id: routeCachePresetId || undefined,
            priority: routePriority,
            weight: routeWeight,
            client_context_window: routeClientCw || undefined,
            tags,
            default_for_tags: defaultForTags,
            reassign_default_tags: reassign,
          },
        });
        if (err) {
          if (extractErrorCode(err) === 'route_default_tag_conflict') {
            routeConflictMsg = extractError(err, m.llm_route_default_taken());
            savingRoute = false;
            return;
          }
          routeError = extractError(err, m.llm_route_create_failed()); savingRoute = false; return;
        }
      }
      showRouteModal = false;
      editingRouteId = null;
      // Refresh routes for the provider that was just saved
      const savedProviderId = routeProviderId;
      if (savedProviderId) {
        // Ensure this provider is expanded so user sees the updated route
        if (!expandedProviderIds.has(savedProviderId)) {
          const next = new Set(expandedProviderIds);
          next.add(savedProviderId);
          expandedProviderIds = next;
        }
      }
      await loadDownstreamProviders();
    } catch (e) {
      routeError = thrownText(e);
    } finally {
      savingRoute = false;
    }
  }

  // What the open confirmation deletes, copied when it opens: a reload of the
  // lists meanwhile changes neither its text nor its target.
  let pendingDelete = $state<{ title: string; message: string; confirmLabel: string; run: () => Promise<void> } | null>(null);

  function confirmPendingDelete() {
    const pending = pendingDelete;
    pendingDelete = null;
    void pending?.run();
  }

  function askDeleteRoute(provider: DownstreamProvider, route: DownstreamRoute) {
    const alias = route.alias || '--';
    pendingDelete = {
      title: provider.byok ? m.llm_override_delete_title() : m.llm_route_delete_title(),
      message: provider.byok
        ? m.llm_override_delete_confirm({ alias, provider: provider.name })
        : m.llm_route_delete_confirm({ alias, model: route.upstream_model || m.llm_no_model(), provider: provider.name }),
      confirmLabel: m.common_delete(),
      run: () => handleDeleteRoute(provider.id, route.id),
    };
  }

  function askDeletePassthrough(provider: DownstreamProvider, policy: RoutePolicyRow) {
    pendingDelete = {
      title: m.llm_path_remove_title(),
      message: m.llm_path_remove_confirm({ path: policy.path_pattern, provider: provider.name }),
      confirmLabel: m.common_remove(),
      run: () => handleDeletePassthrough(provider.id, policy.id),
    };
  }

  async function handleDeleteRoute(providerId: string, routeId: string) {
    routeError = '';
    try {
      const { error: err } = await adminApi.DELETE('/api/v1/admin/downstream-providers/{id}/routes/{route_id}', { params: { path: { id: providerId, route_id: routeId } } });
      if (err) { routeError = extractError(err, m.llm_route_delete_failed()); return; }
      await loadDownstreamProviders();
    } catch (e) {
      routeError = thrownText(e);
    }
  }

  async function handleToggleRouteEnabled(providerId: string, route: DownstreamRoute) {
    routeError = '';
    try {
      const { error: err } = await adminApi.PATCH('/api/v1/admin/downstream-providers/{id}/routes/{route_id}', {
        params: { path: { id: providerId, route_id: route.id } },
        body: { enabled: !route.enabled },
      });
      if (err) { routeError = extractError(err, m.llm_route_toggle_failed()); return; }
      route.enabled = !route.enabled;
      // Another alias may be the clients' model now.
      await loadDownstreamProviders();
    } catch (e) {
      routeError = thrownText(e);
    }
  }

  // --- Passthrough route policy functions ---

  async function togglePassthroughSection(providerId: string) {
    const next = new Set(passthroughExpanded);
    if (next.has(providerId)) {
      next.delete(providerId);
    } else {
      next.add(providerId);
      if (!passthroughPolicies[providerId]) {
        await loadPassthroughPolicies(providerId);
      }
    }
    passthroughExpanded = next;
  }

  async function loadPassthroughPolicies(providerId: string) {
    passthroughLoading = { ...passthroughLoading, [providerId]: true };
    passthroughError = { ...passthroughError, [providerId]: '' };
    try {
      const items = await fetchAllPages<RoutePolicyRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/route-policies', {
          params: { query: { downstream_id: providerId, offset, limit } },
        }));
      passthroughPolicies = { ...passthroughPolicies, [providerId]: items };
    } catch (err) {
      passthroughError = { ...passthroughError, [providerId]: extractError(err, m.common_load_failed()) };
      passthroughPolicies = { ...passthroughPolicies, [providerId]: [] };
    } finally {
      passthroughLoading = { ...passthroughLoading, [providerId]: false };
    }
  }

  async function handleCreatePassthrough(providerId: string) {
    const pathVal = (passthroughNewPath[providerId] ?? '').trim();
    if (!pathVal) return;
    passthroughError = { ...passthroughError, [providerId]: '' };
    const { error: err } = await adminApi.POST('/api/v1/admin/route-policies', {
      body: { downstream_id: providerId, path_pattern: pathVal, enabled: true },
    });
    if (err) {
      passthroughError = { ...passthroughError, [providerId]: extractError(err, m.llm_create_failed()) };
      return;
    }
    passthroughNewPath = { ...passthroughNewPath, [providerId]: '' };
    const nextShow = new Set(passthroughShowAdd);
    nextShow.delete(providerId);
    passthroughShowAdd = nextShow;
    await loadPassthroughPolicies(providerId);
  }

  async function handleTogglePassthrough(providerId: string, policy: RoutePolicyRow) {
    passthroughError = { ...passthroughError, [providerId]: '' };
    const { error: err } = await adminApi.PATCH('/api/v1/admin/route-policies/{id}', {
      params: { path: { id: policy.id } },
      body: { enabled: !policy.enabled },
    });
    if (err) {
      passthroughError = { ...passthroughError, [providerId]: extractError(err, m.llm_toggle_failed()) };
      return;
    }
    const policies = passthroughPolicies[providerId] ?? [];
    passthroughPolicies = {
      ...passthroughPolicies,
      [providerId]: policies.map(p => p.id === policy.id ? { ...p, enabled: !p.enabled } : p),
    };
  }

  async function handleDeletePassthrough(providerId: string, policyId: string) {
    passthroughError = { ...passthroughError, [providerId]: '' };
    const { error: err } = await adminApi.DELETE('/api/v1/admin/route-policies/{id}', {
      params: { path: { id: policyId } },
    });
    if (err) {
      passthroughError = { ...passthroughError, [providerId]: extractError(err, m.common_delete_failed()) };
      return;
    }
      const policies = passthroughPolicies[providerId] ?? [];
      passthroughPolicies = {
        ...passthroughPolicies,
        [providerId]: policies.filter(p => p.id !== policyId),
      };
  }

  // Only the latest read lands: a refresh read before a save must not put the
  // old state back after the save's own re-read.
  let configGen = 0;
  async function loadConfig() {
    const gen = ++configGen;
    configLoading = true;
    try {
      const [serversList, modelsList] = await Promise.all([
        fetchAllPages<ServerResponse>((offset, limit) =>
          adminApi.GET('/api/v1/admin/servers', { params: { query: { offset, limit } } })),
        fetchAllPages<ModelResponse>((offset, limit) =>
          adminApi.GET('/api/v1/admin/models', { params: { query: { offset, limit } } })),
      ]);
      if (gen !== configGen) return;
      setServers(serversList);
      allModels = modelsList;
    } catch (e) {
      if (gen === configGen) toast.error(extractError(e));
    } finally {
      if (gen === configGen) configLoading = false;
    }
  }

  function toggleServer(id: string) {
    const next = new Set(expandedServers);
    if (next.has(id)) next.delete(id); else next.add(id);
    expandedServers = next;
  }

  // -- Autosync --
  let syncingNowId = $state<string | null>(null);

  /**
   * Toggle the per-server autosync flag (force=true skips the liveness re-probe).
   *
   * PATCH, not PUT: a PUT is a full replacement, so sending only the fields this
   * toggle knows about would reset every other setting on the server to the
   * provider's defaults.
   */
  async function toggleAutoSync(server: ServerResponse) {
    const next = !server.auto_sync_enabled;
    const { data, error: err } = await adminApi.PATCH('/api/v1/admin/servers/{id}', {
      params: { path: { id: server.id } },
      body: { auto_sync_enabled: next, force: true },
    });
    if (err || !data) { toast.error(extractError(err, m.llm_autosync_failed())); return; }
    // A read in flight is older than this save: it must not land after it.
    ++configGen;
    configLoading = false;
    setServers(servers.map((s) => (s.id === server.id ? data : s)));
  }

  /** Turn a server on or off: a pass-through's switch on its Pass-through
   *  card, and Enable on an own server that is off. Off, it is not sent to the
   *  gateways, and a pass-through is no longer offered to workspaces or members. */
  async function toggleServerEnabled(server: ServerResponse) {
    const next = !server.enabled;
    const { data, error: err } = await adminApi.PATCH('/api/v1/admin/servers/{id}', {
      params: { path: { id: server.id } },
      body: { enabled: next, force: true },
    });
    if (err || !data) { toast.error(extractError(err, next ? m.llm_gw_server_enable_failed() : m.llm_gw_server_disable_failed())); return; }
    // Reads in flight are older than this save: they must not land after it.
    ++configGen;
    ++downstreamGen;
    configLoading = false;
    downstreamLoading = false;
    setServers(servers.map((s) => (s.id === server.id ? data : s)));
    downstreamProviders = downstreamProviders.map((p) => (p.upstream_server_id === server.id ? { ...p, enabled: data.enabled } : p));
  }

  /** Immediate exact-mirror sync (add + refresh + remove) for one server. */
  async function syncNow(server: ServerResponse) {
    syncingNowId = server.id;
    try {
      const { data, error: err } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/sync-now', { params: { path: { id: server.id } } });
      if (err || !data) { toast.error(extractError(err, m.llm_sync_failed())); return; }
      const parts: string[] = [];
      if (data.added) parts.push(m.llm_sync_added({ count: data.added }));
      if (data.refreshed) parts.push(m.llm_sync_refreshed({ count: data.refreshed }));
      if (data.models_removed) parts.push(m.llm_sync_removed({ count: data.models_removed }));
      if (data.routes_disabled) parts.push(m.llm_sync_routes_disabled({ count: data.routes_disabled }));
      // An endpoint that did not answer changed nothing — say so, or a sync
      // that removed less than expected reads as a bug.
      const silent = data.endpoints.filter((e) => !e.answered);
      if (silent.length) parts.push(silent.length === 1 ? m.llm_sync_silent_one() : m.llm_sync_silent_other({ count: silent.length }));
      toast.success(m.llm_synced({ server: server.name }), parts.length ? parts.join(', ') : m.llm_sync_up_to_date());
      await loadConfig();
    } finally {
      syncingNowId = null;
    }
  }

  // -- Sync Models --
  async function openSync(server: ServerResponse) {
    syncServerId = server.id;
    syncServerName = server.name;
    syncResult = null;
    syncError = '';
    syncSelectedNew = new Set();
    syncSelectedRemoved = new Set();
    syncApplying = false;
    showSyncModal = true;
    syncLoading = true;
    try {
      const { data, error: err } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/sync', { params: { path: { id: server.id } }});
      if (err || !data) { syncError = extractError(err, m.llm_sync_failed()); syncLoading = false; return; }
      syncResult = data;
      // Pre-select all new models
      for (const m of syncResult.new_models || []) {
        syncSelectedNew.add(m.id);
      }
      syncSelectedNew = new Set(syncSelectedNew);
    } catch (e) {
      syncError = thrownText(e);
    } finally {
      syncLoading = false;
    }
  }

  function toggleSyncNew(id: string) {
    const next = new Set(syncSelectedNew);
    if (next.has(id)) next.delete(id); else next.add(id);
    syncSelectedNew = next;
  }

  function toggleSyncRemoved(id: string) {
    const next = new Set(syncSelectedRemoved);
    if (next.has(id)) next.delete(id); else next.add(id);
    syncSelectedRemoved = next;
  }

  async function applySyncChanges() {
    const result = syncResult;
    if (!syncServerId || !result) return;
    syncApplying = true;
    syncError = '';
    try {
      // Add new models
      const newModels = (result.new_models || [])
        .filter((m: DiscoveredModel) => syncSelectedNew.has(m.id))
        .map((m: DiscoveredModel) => ({
          upstream_model: m.id,
          context_window: m.context_window ?? undefined,
          max_output_tokens: m.max_output_tokens ?? undefined,
          supports_vision: m.supports_vision ?? undefined,
          supports_reasoning: m.supports_reasoning ?? undefined,
          supports_function_calling: m.supports_function_calling ?? undefined,
          supports_caching: m.supports_caching ?? undefined,
          supports_audio_input: m.supports_audio_input ?? undefined,
          supports_audio_output: m.supports_audio_output ?? undefined,
          supports_video_input: m.supports_video_input ?? undefined,
          supports_pdf_input: m.supports_pdf_input ?? undefined,
          supports_response_schema: m.supports_response_schema ?? undefined,
          supports_system_messages: m.supports_system_messages ?? undefined,
          upstream_api_format: m.decision_model ? 'systemone' : undefined,
          // The discovered price list travels as one value — prices and the
          // currency they are quoted in are one provider's quote.
          rates: m.rates ?? undefined,
        }));
      if (newModels.length > 0) {
        // from_discovery: these values are the provider's, not the operator's, so
        // they must stay refreshable — pinning them here would freeze an imported
        // model at the price it happened to carry on the day it was reviewed.
        const { error: addErr } = await adminApi.POST('/api/v1/admin/servers/{id}/models', { params: { path: { id: syncServerId } }, body: { models: newModels, from_discovery: true } });
        if (addErr) { syncError = extractError(addErr, m.llm_sync_add_failed()); syncApplying = false; return; }
      }

      // Delete removed models
      const removeIds = (result.removed || [])
        .filter((m: RemovedModelInfo) => syncSelectedRemoved.has(m.id))
        .map((m: RemovedModelInfo) => m.id);
      if (removeIds.length > 0) {
        const { data: delData, error: delErr } = await adminApi.DELETE('/api/v1/admin/servers/{id}/models', { params: { path: { id: syncServerId } }, body: { ids: removeIds } });
        if (delErr) { syncError = extractError(delErr, m.llm_sync_remove_failed()); syncApplying = false; return; }
        notifyOrphanImpact(delData);
      }

      showSyncModal = false;
      await loadConfig();
    } catch (e) {
      syncError = thrownText(e);
    } finally {
      syncApplying = false;
    }
  }

  // -- Model Modal CRUD --
  // Capability + pricing fields, in one place, so the modal, the save builder,
  // and the reset logic stay in sync.
  // Tri-state model overrides ('' inherit / 'true' / 'false'). Capabilities plus
  // the self-healing override — all ride the same inherit/On/Off save + reset path.
  const MODEL_CAP_FIELDS = [
    'supports_vision', 'supports_reasoning', 'supports_function_calling', 'supports_caching',
    'supports_audio_input', 'supports_audio_output', 'supports_video_input', 'supports_pdf_input',
    'supports_response_schema', 'supports_system_messages', 'healing_enabled',
  ] as const;
  // Pricing is a single inheritable field: the whole rate map, with its
  // currency inside it. Half-inherited prices are the borrowed-price hazard the
  // provider-matched resolution ladder exists to prevent, so there is nothing
  // finer-grained to pin or release than this one name.
  const MODEL_PRICE_FIELDS = ['rates'] as const;

  // Inherit with no catalog row leaves reasoning undeclared, and the gateway
  // still asks such a model to reason on a translated request (only a model
  // KNOWN not to reason is spared it). A catalog row is KNOWN when the form
  // links one, or the saved model resolved one and the form keeps its link;
  // an auto-match is decided on save, so the hint is worded conditionally.
  const catalogKnown = $derived(
    !!modelModalForm.catalog_model_id ||
      (!!editingModelData?.resolved_catalog_model_id &&
        modelModalForm.catalog_model_id === (editingModelData.catalog_model_id ?? undefined)),
  );
  const reasoningInheritHint = $derived(
    modelModalForm.supports_reasoning === '' && !catalogKnown
      ? m.llm_reasoning_hint()
      : undefined,
  );

  /** Provenance badge for a field on the model being edited (undefined in add mode). */
  function modelSource(field: string): FieldSource | undefined {
    return editingModelData?.sources?.[field];
  }

  // Reflect the catalog entry resolution currently applies (link or auto-match)
  // into the picker's selection display.
  function syncSelectedCatalog() {
    const id = editingModelData?.resolved_catalog_model_id ?? modelModalForm.catalog_model_id;
    const entry = id ? catalog.find(c => c.id === id) : undefined;
    selectedCatalog = entry ? { id: entry.id, label: `${entry.provider}/${entry.model}` } : null;
  }

  function openEditModel(model: ModelResponse) {
    editingModelData = model;
    modelModalServerId = model.server_id;
    modelModalForm = {
      upstream_model: model.upstream_model,
      context_window: model.context_window ?? undefined,
      max_output_tokens: model.max_output_tokens ?? undefined,
      upstream_api_format: model.own_api_format ?? '',
      model_type: model.model_type || '',
      enabled: model.enabled,
      catalog_model_id: model.catalog_model_id ?? undefined,
      // Tri-state from the RAW (stored) override — '' when the field inherits, so
      // the editor shows "Inherit" and a save never freezes an inherited value.
      supports_vision: boolToTriState(model.supports_vision),
      supports_reasoning: boolToTriState(model.supports_reasoning),
      supports_function_calling: boolToTriState(model.supports_function_calling),
      supports_caching: boolToTriState(model.supports_caching),
      supports_audio_input: boolToTriState(model.supports_audio_input),
      supports_audio_output: boolToTriState(model.supports_audio_output),
      supports_video_input: boolToTriState(model.supports_video_input),
      supports_pdf_input: boolToTriState(model.supports_pdf_input),
      supports_response_schema: boolToTriState(model.supports_response_schema),
      supports_system_messages: boolToTriState(model.supports_system_messages),
      healing_enabled: boolToTriState(model.healing_enabled),
    };
    // The RAW override drives the editor — `null` means the row inherits, so a
    // save never freezes the catalog's list onto the model.
    modelRates = ratesToForm(model.rates, model.resolved_rates?.currency);
    modelRatesOrig = ratesSignature(model.rates);
    // A model with no price in force bills zero and flags every request, and
    // this modal is where that is fixed — so open on it rather than behind a
    // collapsed section the operator has no reason to expand.
    modelPricingOpen = ratesAreEmpty(model.resolved_rates);
    syncSelectedCatalog();
    modelOrig = {};
    for (const f of [...MODEL_CAP_FIELDS, 'context_window', 'max_output_tokens', 'upstream_api_format'] as const) {
      modelOrig[f] = modelModalForm[f];
    }
    modelError = '';
    modelCapabilitiesOpen = false;
    showModelModal = true;
  }

  function openAddModel(serverId: string) {
    editingModelData = null;
    modelModalServerId = serverId;
    modelModalForm = {
      upstream_model: '',
      context_window: undefined,
      max_output_tokens: undefined,
      upstream_api_format: '',
      model_type: '',
      enabled: true,
      catalog_model_id: undefined,
      supports_vision: '',
      supports_reasoning: '',
      supports_function_calling: '',
      supports_caching: '',
      supports_audio_input: '',
      supports_audio_output: '',
      supports_video_input: '',
      supports_pdf_input: '',
      supports_response_schema: '',
      supports_system_messages: '',
      healing_enabled: '',
    };
    modelRates = ratesToForm(null);
    modelRatesOrig = 'inherit';
    modelPricingOpen = false;
    selectedCatalog = null;
    modelError = '';
    modelCapabilitiesOpen = false;
    showModelModal = true;
  }

  // Catalog picker (inherited-from entry). Filters the already-loaded catalog.
  function searchCatalog(query: string): Promise<PickerItem[]> {
    const q = query.trim().toLowerCase();
    const items = catalog
      .filter(c => !q || `${c.provider}/${c.model}`.toLowerCase().includes(q))
      .slice(0, 50)
      .map(c => ({ id: c.id, label: `${c.provider}/${c.model}`, sublabel: c.model_type ?? undefined }));
    return Promise.resolve(items);
  }
  function onSelectCatalog(item: PickerItem | null) {
    selectedCatalog = item;
    modelModalForm.catalog_model_id = item?.id;
  }

  async function handleSaveModel() {
    modelError = '';
    savingModel = true;
    // ADD sends every explicit value (On/Off, an overridden price list); inherited
    // fields are simply omitted. EDIT sends only fields the operator CHANGED: a
    // value switched back to "Inherit" goes in `reset_fields` (release the
    // override), a changed value is sent as a new override, and an untouched field
    // is left alone so a synced/inherited value is never silently re-pinned.
    const editing = !!editingModelData;
    const caps: Record<string, boolean> = {};
    const limits: Record<string, number> = {};
    const reset_fields: string[] = [];
    for (const f of MODEL_CAP_FIELDS) {
      const v = modelModalForm[f];
      if (editing && v === modelOrig[f]) continue;
      if (v === 'true') caps[f] = true;
      else if (v === 'false') caps[f] = false;
      else if (editing) reset_fields.push(f);
    }
    // The whole price list is one pinnable field: send it when the operator
    // edited it, name it in `reset_fields` when they released it back to
    // inherited, and leave it out entirely when they didn't touch it.
    const ratesOverride = formToRates(modelRates);
    const ratesChanged = !editing || ratesSignature(ratesOverride) !== modelRatesOrig;
    const pricing: { rates?: components['schemas']['Rates'] } = {};
    if (ratesChanged) {
      if (ratesOverride) pricing.rates = ratesOverride;
      else if (editing) reset_fields.push(MODEL_PRICE_FIELDS[0]);
    }
    for (const f of ['context_window', 'max_output_tokens'] as const) {
      const v = modelModalForm[f];
      if (editing && v === modelOrig[f]) continue;
      if (v != null && !Number.isNaN(v)) limits[f] = v;
      else if (editing) reset_fields.push(f);
    }
    try {
      if (editingModelData) {
        const { error: err } = await adminApi.PATCH('/api/v1/admin/models/{id}', {
          params: { path: { id: editingModelData.id } },
          body: {
            ...limits,
            // '' clears the model's own, and it follows its server again.
            upstream_api_format: modelModalForm.upstream_api_format === modelOrig.upstream_api_format
              ? undefined
              : modelModalForm.upstream_api_format,
            model_type: modelModalForm.model_type || undefined,
            enabled: modelModalForm.enabled,
            // Only a changed link is sent: `null` clears one the model had, an
            // unchanged picker sends nothing (re-sending would re-check a link
            // the save is not about).
            catalog_model_id: (modelModalForm.catalog_model_id || null) === (editingModelData.catalog_model_id ?? null)
              ? undefined
              : (modelModalForm.catalog_model_id || null),
            reset_fields,
            ...caps,
            ...pricing,
          },
        });
        if (err) { modelError = extractError(err, m.common_unknown_error()); savingModel = false; return; }
      } else if (modelModalServerId) {
        const { error: err } = await adminApi.POST('/api/v1/admin/servers/{id}/models', {
          params: { path: { id: modelModalServerId } },
          body: { models: [{
            upstream_model: modelModalForm.upstream_model,
            context_window: modelModalForm.context_window || undefined,
            max_output_tokens: modelModalForm.max_output_tokens || undefined,
            upstream_api_format: modelModalForm.upstream_api_format || undefined,
            model_type: modelModalForm.model_type || undefined,
            catalog_model_id: modelModalForm.catalog_model_id || undefined,
            ...caps,
            ...pricing,
          }] },
        });
        if (err) { modelError = extractError(err, m.common_unknown_error()); savingModel = false; return; }
      }
      showModelModal = false;
      editingModelData = null;
      await loadConfig();
    } catch (e) {
      modelError = thrownText(e);
    } finally {
      savingModel = false;
    }
  }

  async function handleToggleModelEnabled(model: ModelResponse) {
    modelError = '';
    try {
      const { error: err } = await adminApi.PATCH('/api/v1/admin/models/{id}', {
        params: { path: { id: model.id } },
        body: { enabled: !model.enabled },
      });
      if (err) { modelError = extractError(err, m.llm_model_toggle_failed()); return; }
      model.enabled = !model.enabled;
    } catch (e) {
      modelError = thrownText(e);
    }
  }

  // -- Catalog --
  // Only the latest read lands: a refresh read before a save must not put the
  // old state back after the save's own re-read.
  let catalogGen = 0;
  async function loadCatalog() {
    const gen = ++catalogGen;
    catalogLoading = true;
    try {
      const entries = await fetchAllPages<CatalogEntry>((offset, limit) =>
        adminApi.GET('/api/v1/admin/catalog', { params: { query: { offset, limit } } }));
      if (gen === catalogGen) {
        catalog = entries;
        if (pendingCatalogEntry) showCatalogEntry(pendingCatalogEntry);
      }
    } catch (e) {
      if (gen === catalogGen) toast.error(extractError(e));
    } finally {
      if (gen === catalogGen) catalogLoading = false;
    }
  }

  async function handleBulkUpdateModels(serverId: string, enabled: boolean) {
    bulkModelUpdating = true;
    bulkModelError = '';
    const { error: err } = await adminApi.POST('/api/v1/admin/models/actions/bulk-update', {
      body: { server_id: serverId, enabled },
    });
    if (err) {
      bulkModelError = extractError(err, m.common_failed());
    } else {
      bulkModelConfirm = null;
      await loadConfig();
    }
    bulkModelUpdating = false;
  }

  async function handleCatalogBulkAction() {
    if (!catalogBulkAction) return;
    catalogBulkLoading = true;
    catalogBulkError = '';
    try {
      const { error: err } = catalogBulkAction === 'remove-seeded'
        ? await adminApi.POST('/api/v1/admin/catalog/actions/remove-seeded', {})
        : await adminApi.POST('/api/v1/admin/catalog/actions/reset', {});
      if (err) {
        catalogBulkError = extractError(err, m.common_failed());
        return;
      }
      catalogBulkAction = null;
      // A removal unlinks the models pinned to its entries: reload them too.
      await Promise.all([loadCatalog(), loadConfig()]);
    } catch (e: unknown) {
      catalogBulkError = e instanceof Error ? e.message : m.llm_network_error();
    } finally {
      catalogBulkLoading = false;
    }
  }

  function openEditCatalog(entry: CatalogEntry) {
    editingCatalogData = entry;
    catalogModalForm = {
      server_id: entry.server_id ?? '',
      provider: entry.provider,
      model: entry.model,
      model_type: entry.model_type || '',
      context_window: entry.context_window ?? undefined,
      max_output_tokens: entry.max_output_tokens ?? undefined,
      output_vector_size: entry.output_vector_size ?? undefined,
      supports_vision: entry.supports_vision === true,
      supports_reasoning: entry.supports_reasoning === true,
      supports_function_calling: entry.supports_function_calling === true,
      supports_caching: entry.supports_caching === true,
      supports_audio_input: entry.supports_audio_input === true,
      supports_audio_output: entry.supports_audio_output === true,
      supports_video_input: entry.supports_video_input === true,
      supports_pdf_input: entry.supports_pdf_input === true,
      supports_response_schema: entry.supports_response_schema === true,
      supports_system_messages: entry.supports_system_messages === true,
    };
    catalogRates = ratesToForm(entry.rates ?? EMPTY_RATES);
    catalogError = '';
    showCatalogModal = true;
  }

  function openAddCatalog() {
    editingCatalogData = null;
    catalogModalForm = {
      server_id: '',
      provider: 'openai',
      model: '',
      model_type: '',
      context_window: undefined,
      max_output_tokens: undefined,
      output_vector_size: undefined,
      supports_vision: false,
      supports_reasoning: false,
      supports_function_calling: false,
      supports_caching: false,
      supports_audio_input: false,
      supports_audio_output: false,
      supports_video_input: false,
      supports_pdf_input: false,
      supports_response_schema: false,
      supports_system_messages: false,
    };
    catalogRates = ratesToForm(EMPTY_RATES);
    catalogError = '';
    showCatalogModal = true;
  }

  async function handleSaveCatalog() {
    catalogError = '';
    const catCaps = {
      supports_vision: catalogModalForm.supports_vision || undefined,
      supports_reasoning: catalogModalForm.supports_reasoning || undefined,
      supports_function_calling: catalogModalForm.supports_function_calling || undefined,
      supports_caching: catalogModalForm.supports_caching || undefined,
      supports_audio_input: catalogModalForm.supports_audio_input || undefined,
      supports_audio_output: catalogModalForm.supports_audio_output || undefined,
      supports_video_input: catalogModalForm.supports_video_input || undefined,
      supports_pdf_input: catalogModalForm.supports_pdf_input || undefined,
      supports_response_schema: catalogModalForm.supports_response_schema || undefined,
      supports_system_messages: catalogModalForm.supports_system_messages || undefined,
    };
    // The whole price list, as one atom. The editor never leaves the overriding
    // state here (the catalog inherits from nothing), so this is always a map —
    // an empty one being the operator saying no price is known.
    const catRates = formToRates(catalogRates) ?? EMPTY_RATES;
    let savedId: string | null = null;
    try {
      if (editingCatalogData) {
        const { error: err } = await adminApi.PATCH('/api/v1/admin/catalog/{id}', {
          params: { path: { id: editingCatalogData.id } },
          body: { ...catalogPatch(editingCatalogData, catalogModalForm), rates: catRates },
        });
        if (err) { catalogError = extractError(err, m.common_unknown_error()); return; }
        savedId = editingCatalogData.id;
      } else {
        const { data: created, error: err } = await adminApi.POST('/api/v1/admin/catalog', {
          body: {
            server_id: catalogModalForm.server_id || undefined,
            provider: catalogModalForm.provider,
            model: catalogModalForm.model,
            model_type: catalogModalForm.model_type || undefined,
            context_window: catalogModalForm.context_window || undefined,
            max_output_tokens: catalogModalForm.max_output_tokens || undefined,
            output_vector_size: catalogModalForm.output_vector_size || undefined,
            rates: catRates,
            ...catCaps,
          },
        });
        if (err) { catalogError = extractError(err, m.common_unknown_error()); return; }
        savedId = created?.id ?? null;
      }
      showCatalogModal = false;
      editingCatalogData = null;
      await loadCatalog();
      showCatalogEntry(savedId);
    } catch (e) {
      catalogError = thrownText(e);
    }
  }

  // -- Delete --
  function confirmDeleteServer(server: ServerResponse) {
    const modelCount = (modelsByServer[server.id] || []).length;
    deleteTarget = { type: 'server', id: server.id, label: `${server.name} (${modelCountText(modelCount)})` };
  }

  function confirmDeleteModel(model: ModelResponse) {
    deleteTarget = { type: 'model', id: model.id, label: model.upstream_model, serverId: model.server_id };
  }

  function confirmDeleteCatalog(entry: CatalogEntry) {
    deleteTarget = { type: 'catalog', id: entry.id, label: `${entry.provider}/${entry.model}` };
  }

  let deleteError = $state('');

  function cancelDelete() { deleteTarget = null; deleteError = ''; }

  // Surface the orphaned-route fallout of a delete (model/server) so the operator
  // knows which downstreams now hold a dead route to clean up.
  function notifyOrphanImpact(data: { impact?: components['schemas']['ActionImpact'] | null } | undefined) {
    const left = serverDeleteText(data);
    if (left.orphaned) toast.warning(m.llm_server_routes_orphaned(), left.text);
  }

  async function executeDelete() {
    if (!deleteTarget) return;
    deleting = true;
    deleteError = '';
    if (deleteTarget.type === 'server') {
      const { data, error: err } = await adminApi.DELETE('/api/v1/admin/servers/{id}', { params: { path: { id: deleteTarget.id } } });
      if (err) { deleteError = extractError(err, m.llm_gw_server_delete_failed()); deleting = false; return; }
      notifyOrphanImpact(data);
      // A server delete may drop its downstream (a mirror, a pass-through).
      await Promise.all([loadConfig(), loadDownstreamProviders()]);
    } else if (deleteTarget.type === 'model') {
      const { data, error: err } = await adminApi.DELETE('/api/v1/admin/models/{id}', { params: { path: { id: deleteTarget.id } } });
      if (err) { deleteError = extractError(err, m.llm_model_delete_failed()); deleting = false; return; }
      notifyOrphanImpact(data);
      await loadConfig();
    } else {
      const { error: err } = await adminApi.DELETE('/api/v1/admin/catalog/{id}', { params: { path: { id: deleteTarget.id } } });
      if (err) { deleteError = extractError(err, m.llm_catalog_delete_failed()); deleting = false; return; }
      // A removal unlinks the models pinned to the entry: reload them too.
      await Promise.all([loadCatalog(), loadConfig()]);
    }
    deleteTarget = null;
    deleteError = '';
    deleting = false;
  }
</script>

<!-- ===== Delete Confirmation Modal ===== -->
{#if deleteTarget}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="fixed inset-0 z-50 flex items-center justify-center p-4" onkeydown={(e) => { if (e.key === 'Escape') cancelDelete(); }}>
    <button class="absolute inset-0 bg-(--bg-scrim-strong) backdrop-blur-xs cursor-default" onclick={cancelDelete} tabindex="-1" aria-label={m.llm_close_dialog()}></button>
    <div class="relative bg-(--bg-secondary) border border-(--border) rounded-2xl shadow-(--shadow-pop) max-w-sm w-full p-6 animate-dialog-in" role="dialog" aria-modal="true" tabindex="-1" {@attach fromAction(focusTrap, () => ({ autoFocus: 'close-button' as const }))}>
      <div class="w-12 h-12 rounded-full bg-(--error)/10 flex items-center justify-center mx-auto mb-4">
        <Icon name="triangleAlert" size="lg" tone="error" />
      </div>
      <h3 class="text-lg font-semibold text-(--text-primary) text-center">
        {deleteTarget.type === 'server' ? m.llm_delete_server_q() : deleteTarget.type === 'model' ? m.llm_delete_model_q() : m.llm_delete_catalog_q()}
      </h3>
      <p class="text-sm text-(--text-secondary) text-center mt-2">{m.llm_delete_will_remove()}</p>
      <p class="text-center mt-1">
        <code class="text-sm font-mono text-(--text-primary) bg-(--bg-primary) px-2 py-0.5 rounded-sm">{deleteTarget.label}</code>
      </p>
      {#if deleteTarget.type === 'server'}
        <p class="text-xs text-(--error) text-center mt-2">{m.llm_delete_all_models()}</p>
      {/if}
      {#if deleteTarget.type === 'server' || deleteTarget.type === 'model'}
        <p class="text-xs text-(--text-secondary) text-center mt-2">
          <RichText
            text={deleteTarget.type === 'server' ? m.llm_delete_routes_server() : m.llm_delete_routes_model()}
            strongClass="font-normal text-(--warning)"
          />
        </p>
      {/if}
      <p class="text-xs text-(--error) text-center mt-3">{m.llm_cannot_undo()}</p>
      <FormError message={deleteError} class="mt-3" />
      <div class="flex gap-3 mt-6">
        <button onclick={cancelDelete} class="flex-1 px-4 py-2.5 rounded-lg border border-(--border) text-sm font-medium text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
        <button onclick={executeDelete} disabled={deleting} class="flex-1 px-4 py-2.5 rounded-lg bg-(--error) hover:bg-(--error)/85 text-(--error-fg) text-sm font-medium transition-colors disabled:opacity-50 flex items-center justify-center gap-2">
          {#if deleting}<Spinner />{/if}
          {m.common_delete()}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- ===== Bulk Disable All Models Confirmation ===== -->
{#if bulkModelConfirm}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="fixed inset-0 z-50 flex items-center justify-center p-4" onkeydown={(e) => { if (e.key === 'Escape') bulkModelConfirm = null; }}>
    <button class="absolute inset-0 bg-(--bg-scrim-strong) backdrop-blur-xs cursor-default" onclick={() => bulkModelConfirm = null} tabindex="-1" aria-label={m.llm_close_dialog()}></button>
    <div class="relative bg-(--bg-secondary) border border-(--border) rounded-2xl shadow-(--shadow-pop) max-w-sm w-full p-6 animate-dialog-in" role="dialog" aria-modal="true" tabindex="-1" {@attach fromAction(focusTrap, () => ({ autoFocus: 'close-button' as const }))}>
      <div class="w-12 h-12 rounded-full bg-(--error)/10 flex items-center justify-center mx-auto mb-4">
        <Icon name="triangleAlert" size="lg" tone="error" />
      </div>
      <h3 class="text-lg font-semibold text-(--text-primary) text-center">{m.llm_disable_all_q()}</h3>
      <p class="text-sm text-(--text-secondary) text-center mt-2">{m.llm_disable_all_text({ count: bulkModelConfirm.modelCount, server: bulkModelConfirm.serverName })}</p>
      <p class="text-xs text-(--error) text-center mt-2">{m.llm_disable_all_effect()}</p>
      <FormError message={bulkModelError} class="mt-3" />
      <div class="flex gap-3 mt-6">
        <button onclick={() => bulkModelConfirm = null} class="flex-1 px-4 py-2.5 rounded-lg border border-(--border) text-sm font-medium text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
        <button onclick={() => { if (bulkModelConfirm) handleBulkUpdateModels(bulkModelConfirm.serverId, false); }} disabled={bulkModelUpdating} class="flex-1 px-4 py-2.5 rounded-lg bg-(--error) hover:bg-(--error)/85 text-(--error-fg) text-sm font-medium transition-colors disabled:opacity-50 flex items-center justify-center gap-2">
          {#if bulkModelUpdating}<Spinner />{/if}
          {m.llm_disable_all()}
        </button>
      </div>
    </div>
  </div>
{/if}

<!-- ===== Catalog Bulk Action Confirmation ===== -->
{#if catalogBulkAction}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="fixed inset-0 z-50 flex items-center justify-center p-4" onkeydown={(e) => { if (e.key === 'Escape') catalogBulkAction = null; }}>
    <button class="absolute inset-0 bg-(--bg-scrim-strong) backdrop-blur-xs cursor-default" onclick={() => catalogBulkAction = null} tabindex="-1" aria-label={m.llm_close_dialog()}></button>
    <div class="relative bg-(--bg-secondary) border border-(--border) rounded-2xl shadow-(--shadow-pop) max-w-sm w-full p-6 animate-dialog-in" role="dialog" aria-modal="true" tabindex="-1" {@attach fromAction(focusTrap, () => ({ autoFocus: 'close-button' as const }))}>
      <div class="w-12 h-12 rounded-full bg-(--error)/10 flex items-center justify-center mx-auto mb-4">
        <Icon name="triangleAlert" size="lg" tone="error" />
      </div>
      {#if catalogBulkAction === 'remove-seeded'}
        <h3 class="text-lg font-semibold text-(--text-primary) text-center">{m.llm_remove_seeded_q()}</h3>
        <p class="text-sm text-(--text-secondary) text-center mt-2"><RichText text={m.llm_remove_seeded_text({ count: seededCount })} /></p>
        <p class="text-xs text-(--text-secondary) text-center mt-2">{m.llm_remove_seeded_final()}</p>
      {:else}
        <h3 class="text-lg font-semibold text-(--text-primary) text-center">{m.llm_reset_catalog_q()}</h3>
        <p class="text-sm text-(--text-secondary) text-center mt-2"><RichText text={m.llm_reset_catalog_text({ count: catalog.length })} /></p>
        <p class="text-xs text-(--error) text-center mt-2">{m.llm_reset_catalog_lost()}</p>
      {/if}
      <FormError message={catalogBulkError} class="mt-3" />
      <div class="flex gap-3 mt-6">
        <button onclick={() => catalogBulkAction = null} class="flex-1 px-4 py-2.5 rounded-lg border border-(--border) text-sm font-medium text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
        <button onclick={handleCatalogBulkAction} disabled={catalogBulkLoading} class="flex-1 px-4 py-2.5 rounded-lg bg-(--error) hover:bg-(--error)/85 text-(--error-fg) text-sm font-medium transition-colors disabled:opacity-50 flex items-center justify-center gap-2">
          {#if catalogBulkLoading}<Spinner />{/if}
          {catalogBulkAction === 'remove-seeded' ? m.llm_remove_seeded() : m.llm_reset_catalog()}
        </button>
      </div>
    </div>
  </div>
{/if}

<ServerWizard
  open={showWizard}
  onclose={() => (showWizard = false)}
  oncreated={(serverId) => {
    showWizard = false;
    // Land on the new server rather than back on the table: what comes next —
    // its endpoints, its models, its capacity — all lives there.
    void goto(thref(tenantSlug, `/gateways/llm/servers/${serverId}`));
  }}
/>

<!-- ===== Sync Models Modal ===== -->
<Modal open={showSyncModal} title={m.llm_sync_title()} onclose={() => showSyncModal = false}>
  <p class="text-sm text-(--text-secondary) mb-4">{m.llm_sync_discover_on()} <span class="font-medium text-(--text-primary)">{syncServerName}</span></p>

  {#if syncLoading}
    <div class="flex items-center gap-3 py-12 justify-center text-(--text-secondary)">
      <div class="w-5 h-5 border-2 border-(--accent) border-t-transparent rounded-full animate-spin"></div>
      {m.llm_sync_discovering()}
    </div>
  {:else if syncError && !syncResult}
    <FormError message={syncError} />
  {:else if syncResult}
    {const sync = $derived(syncResult)}
    {#if sync.endpoints.length > 1 || sync.endpoints.some((e) => !e.answered || e.kept)}
      <div class="mb-6 space-y-1" data-testid="sync-endpoints">
        <h4 class="text-sm font-semibold text-(--text-secondary) mb-1">{m.llm_server_endpoints()}</h4>
        {#each sync.endpoints as ep (ep.endpoint_id)}
          <p class="text-xs text-(--text-secondary)">
            <span class="font-mono text-(--text-primary)">{ep.url}</span> —
            {#if !ep.answered}
              {m.llm_sync_no_answer({ reason: ep.reason ?? m.llm_sync_no_reason() })}
            {:else if ep.kept}
              {m.llm_sync_listed_kept({ count: ep.listed, reason: keptReason(ep.kept) })}
            {:else}
              {m.llm_sync_listed({ count: ep.listed })}
            {/if}
          </p>
        {/each}
      </div>
    {/if}
    <!-- New models -->
    {#if (sync.new_models || []).length > 0}
      <div class="mb-6">
        <div class="flex items-center justify-between mb-2">
          <h4 class="text-sm font-semibold text-(--success)">{m.llm_sync_new({ count: sync.new_models.length })}</h4>
          <button onclick={() => {
            if (syncSelectedNew.size === sync.new_models.length) {
              syncSelectedNew = new Set();
            } else {
              syncSelectedNew = new Set(sync.new_models.map((m: DiscoveredModel) => m.id));
            }
          }} class="text-xs text-(--accent) hover:text-(--accent-hover)">
            {syncSelectedNew.size === sync.new_models.length ? m.llm_select_none() : m.llm_select_all()}
          </button>
        </div>
        <div class="space-y-1.5">
          {#each sync.new_models as model}
            <label class="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-(--bg-elevated) transition-colors cursor-pointer">
              <input type="checkbox" checked={syncSelectedNew.has(model.id)} onchange={() => toggleSyncNew(model.id)} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" />
              <span class="font-mono text-sm text-(--text-primary) flex-1">{model.id}</span>
              {#if model.decision_model}
                <span class="text-xs text-(--text-secondary)">{m.llm_decision_model()}</span>
              {/if}
              {#if model.context_window}
                <span class="text-xs text-(--text-secondary)">{m.llm_ctx({ size: (model.context_window / 1000).toFixed(0) })}</span>
              {/if}
            </label>
          {/each}
        </div>
      </div>
    {/if}

    <!-- Existing models -->
    {#if (sync.existing || []).length > 0}
      <div class="mb-6">
        <h4 class="text-sm font-semibold text-(--text-secondary) mb-2">{m.llm_sync_existing({ count: sync.existing.length })}</h4>
        <div class="space-y-1">
          {#each sync.existing as model}
            <div class="flex items-center gap-3 px-3 py-2 rounded-lg opacity-60">
              <Icon name="check" size="sm" tone="success" />
              <span class="font-mono text-sm text-(--text-primary)">{model.upstream_model}</span>
            </div>
          {/each}
        </div>
      </div>
    {/if}

    <!-- Removed models -->
    {#if (sync.removed || []).length > 0}
      {#if sync.unattended_refuses}
        <div class="mb-4" data-testid="sync-unattended-refuses">
          <Callout severity="warning" title={m.llm_sync_short_title()}>
            {m.llm_sync_short_text()}
          </Callout>
        </div>
      {/if}
      <div class="mb-6">
        <div class="flex items-center justify-between mb-2">
          <h4 class="text-sm font-semibold text-(--warning)">{m.llm_sync_removed_title({ count: sync.removed.length })}</h4>
          <button onclick={() => {
            if (syncSelectedRemoved.size === sync.removed.length) {
              syncSelectedRemoved = new Set();
            } else {
              syncSelectedRemoved = new Set(sync.removed.map((m: RemovedModelInfo) => m.id));
            }
          }} class="text-xs text-(--accent) hover:text-(--accent-hover)">
            {syncSelectedRemoved.size === sync.removed.length ? m.llm_select_none() : m.llm_select_all()}
          </button>
        </div>
        <div class="space-y-1.5">
          {#each sync.removed as model}
            <label class="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-(--bg-elevated) transition-colors cursor-pointer">
              <input type="checkbox" checked={syncSelectedRemoved.has(model.id)} onchange={() => toggleSyncRemoved(model.id)} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" />
              <span class="font-mono text-sm text-(--text-primary) flex-1">{model.upstream_model}</span>
              {#if model.in_use}
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-(--error)/15 text-(--error)" title={m.llm_sync_in_use_title()}>
                  <Icon name="triangleAlert" size="sm" tone="warning" />
                  {model.route_count ? m.llm_sync_in_use_routes({ routes: routeCountText(model.route_count) }) : m.llm_sync_in_use()}
                </span>
              {/if}
            </label>
          {/each}
        </div>
      </div>
    {/if}

    <!-- No changes -->
    {#if (sync.new_models || []).length === 0 && (sync.removed || []).length === 0}
      <div class="py-8 text-center">
        <div class="mx-auto mb-2 inline-block"><Icon name="check" size="lg" tone="success" /></div>
        <p class="text-(--text-secondary)">{m.llm_sync_all()}</p>
      </div>
    {/if}

    <FormError message={syncError} class="mb-4" />
  {/if}

  <div class="flex gap-3 mt-4">
    {#if syncResult && (syncSelectedNew.size > 0 || syncSelectedRemoved.size > 0)}
      <button onclick={applySyncChanges} disabled={syncApplying} class="btn-primary px-5 flex items-center gap-2">
        {#if syncApplying}<Spinner />{/if}
        {m.llm_sync_apply({ added: syncSelectedNew.size, removed: syncSelectedRemoved.size })}
      </button>
    {/if}
    <button onclick={() => showSyncModal = false} class="px-5 py-2 border border-(--border) rounded-lg text-(--text-secondary) text-sm hover:text-(--text-primary) transition-colors">{m.common_close()}</button>
  </div>
</Modal>

{#if collisions.length > 0}
  <div class="px-6 pt-4">
    <Callout
      severity="warning"
      title={collisions.length === 1 ? m.llm_collisions_one() : m.llm_collisions_other({ count: collisions.length })}
    >
      {#snippet children()}
        <ul class="mt-1 space-y-1 text-xs">
          {#each collisions as c (c.alias)}
            <li>
              <span class="font-mono text-(--text-primary)">{c.alias}</span>
              <span class="text-(--text-secondary)">
                → {c.targets.map((t) => `${t.provider_name}:${t.upstream_model}`).join(' · ')}</span>
            </li>
          {/each}
        </ul>
        <p class="mt-1.5 text-xs text-(--text-tertiary)">
          {m.llm_collisions_text()}
        </p>
      {/snippet}
    </Callout>
  </div>
{/if}

{#snippet providerBody(provider: DownstreamProvider, keepRoute: (route: DownstreamRoute) => boolean)}
              {const providerRoutes = $derived(allProviderRoutes[provider.id] ?? [])}
              {const visibleRoutes = $derived(providerRoutes.filter(keepRoute))}
              {const ptPolicies = $derived(passthroughPolicies[provider.id] ?? [])}
              {const ptExpanded = $derived(passthroughExpanded.has(provider.id))}
              {const ptLoading = $derived(passthroughLoading[provider.id] ?? false)}
              {const ptError = $derived(passthroughError[provider.id] ?? '')}
              {const ptShowAdd = $derived(passthroughShowAdd.has(provider.id))}
              <div class="border-t border-(--border)">
                  {#if provider.byok}
                    <p class="px-5 py-3 text-xs text-(--text-secondary) border-b border-(--border)">
                      {m.llm_byok_intro()}
                      {visibleRoutes.length > 0 ? m.llm_byok_intro_routes() : m.llm_byok_intro_none()}
                    </p>
                  {/if}
                  {#if visibleRoutes.length > 0}
                    <table class="w-full text-sm">
                      <thead>
                        <tr class="border-b border-(--border) bg-(--bg-primary)/30">
                          <th class="px-5 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_alias()}</th>
                          <th class="px-5 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_upstream_model()}</th>
                          <th class="px-5 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_server()}</th>
                          <th class="px-5 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_col_cw()}</th>
                          <th class="px-5 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_col_pw()}</th>
                          <th class="px-5 py-2.5 text-center text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_status()}</th>
                          <th class="px-5 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {#each visibleRoutes as route (route.id)}
                          <tr class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors">
                            <td class="px-5 py-2.5 font-medium text-(--text-primary) font-mono">
                              {route.alias || '--'}
                              {#if route.model_type && route.model_type !== 'text'}
                                <span class="ml-1.5 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium {modelTypeBadgeClass(route.model_type)}">{modelTypeLabel(route.model_type)}</span>
                              {/if}
                              {#if route.resolved_supports_vision}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-teal-bg) text-(--success)">{m.llm_cap_vision()}</span>{/if}
                              {#if route.resolved_supports_function_calling}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--warning-bg) text-(--warning)">{m.llm_cap_tools()}</span>{/if}
                              {#if route.resolved_supports_reasoning}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-violet-bg) text-(--tag-violet-text)">{m.llm_cap_reasoning()}</span>{/if}
                              {#if route.resolved_supports_caching}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-blue-bg) text-(--tag-blue-text)">{m.llm_cap_cache()}</span>{/if}
                              {#if route.resolved_supports_audio_input}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-cyan-bg) text-(--tag-cyan-text)">{m.llm_cap_audio_in()}</span>{/if}
                              {#if route.resolved_supports_audio_output}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-cyan-bg) text-(--tag-cyan-text)">{m.llm_cap_audio_out()}</span>{/if}
                              {#if route.resolved_supports_video_input}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-pink-bg) text-(--tag-pink-text)">{m.llm_type_video()}</span>{/if}
                              {#if route.resolved_supports_pdf_input}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-orange-bg) text-(--tag-orange-text)">{m.llm_cap_pdf()}</span>{/if}
                              {#if route.resolved_supports_response_schema}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-teal-bg) text-(--tag-teal-text)">{m.llm_cap_schema()}</span>{/if}
                              {#if !route.resolved_supports_system_messages}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--error-bg) text-(--error)">{m.llm_cap_no_system()}</span>{/if}
                              {#if route.cache_preset_name}<span class="ml-1 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-violet-bg) text-(--tag-violet-text)" title={m.llm_cached_title({ preset: route.cache_preset_name })}>{m.llm_cached()}</span>{/if}
                              {#each route.client_models as use (`${use.client}:${use.role}`)}<span class="ml-1"><TagBadge color="teal" title={clientModelTitle(use)}>{use.client}:{use.role}</TagBadge></span>{/each}
                            </td>
                            <td class="px-5 py-2.5 text-(--text-secondary) font-mono">{route.upstream_model || '--'}</td>
                            <td class="px-5 py-2.5">
                              <span class="inline-flex items-center gap-1.5 text-xs text-(--text-secondary)">
                                <ProviderIcon name={route.provider || 'custom'} size="sm" className="shrink-0" />
                                {route.server_name || '--'}
                              </span>
                            </td>
                            <td class="px-5 py-2.5 text-right font-mono text-(--text-secondary)">{route.client_context_window ? `${(route.client_context_window / 1000).toFixed(0)}k` : '--'}</td>
                            <td class="px-5 py-2.5 text-right font-mono text-(--text-secondary)">{route.priority ?? 0}/{route.weight ?? 1}</td>
                            <td class="px-5 py-2.5 text-center">
                              <div class="flex items-center justify-center gap-1">
                                <Switch
                                  size="sm"
                                  checked={route.enabled}
                                  label={m.llm_enable_name({ name: route.alias || '--' })}
                                  save={() => handleToggleRouteEnabled(provider.id, route)}
                                  disabled={route.model_id === null}
                                  title={route.model_id === null ? m.llm_route_orphaned_title() : (route.enabled ? m.llm_route_on() : m.llm_route_off())}
                                />
                                {#if route.auto_synced}
                                  <span class="text-[9px] text-(--tag-blue-text)" title={m.llm_route_synced_title()}>S</span>
                                {/if}
                                {#if route.disabled_reason === 'upstream_model_deleted' || route.model_id === null}
                                  <span class="inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--error-bg) text-(--error)" title={m.llm_route_model_deleted_title()}>{m.llm_route_orphaned()}</span>
                                {:else if route.disabled_reason === 'upstream_model_vanished'}
                                  <span class="inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-orange-bg) text-(--tag-orange-text)" title={m.llm_route_vanished_title()}>{m.llm_route_unavailable()}</span>
                                {/if}
                              </div>
                            </td>
                            <td class="px-5 py-2.5 text-right">
                              <div class="flex items-center justify-end gap-3">
                                <button onclick={() => openEditRoute(provider.id, route)} class="text-xs text-(--accent) hover:underline font-medium">{m.common_edit()}</button>
                                <button onclick={() => askDeleteRoute(provider, route)} class="text-xs text-(--error) hover:underline font-medium">{m.common_delete()}</button>
                              </div>
                            </td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  {:else}
                    <div class="px-6 py-6 text-center text-sm text-(--text-secondary)">
                      {m.llm_no_routes()}
                    </div>
                  {/if}
                  <FormError message={routeError} class="mx-4 mb-3" />

                  <!-- Forwarded paths -->
                  <div class="border-t border-(--border)">
                    <button
                      onclick={() => togglePassthroughSection(provider.id)}
                      aria-expanded={ptExpanded}
                      class="flex items-center gap-2 w-full px-5 py-3 text-left hover:bg-(--bg-elevated) transition-colors"
                    >
                      <span class="inline-flex transition-transform {ptExpanded ? 'rotate-90' : ''}"><Icon name="chevronRight" size="sm" tone="neutral" /></span>
                      <span class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider">{m.llm_forwarded_paths()}</span>
                      <span class="px-1.5 py-0.5 text-[10px] font-mono rounded-full bg-(--bg-primary) text-(--text-secondary) border border-(--border)">{ptPolicies.length}</span>
                    </button>

                    {#if ptExpanded}
                      <div class="px-5 pb-4">
                        {#if ptLoading}
                          <div class="py-2"><Skeleton count={2} /></div>
                        {:else}
                          {#if ptPolicies.length > 0}
                            <table class="w-full text-sm mb-3">
                              <thead>
                                <tr class="border-b border-(--border) bg-(--bg-primary)/30">
                                  <th class="px-4 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_col_path()}</th>
                                  <th class="px-4 py-2 text-center text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_status()}</th>
                                  <th class="px-4 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
                                </tr>
                              </thead>
                              <tbody>
                                {#each ptPolicies as policy (policy.id)}
                                  <tr class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors">
                                    <td class="px-4 py-2 font-mono text-sm text-(--text-primary)">{policy.path_pattern}</td>
                                    <td class="px-4 py-2 text-center">
                                      <Switch
                                        size="sm"
                                        checked={policy.enabled}
                                        label={m.llm_enable_name({ name: policy.path_pattern })}
                                        save={() => handleTogglePassthrough(provider.id, policy)}
                                        title={policy.enabled ? m.common_enabled() : m.common_disabled()}
                                      />
                                    </td>
                                    <td class="px-4 py-2 text-right">
                                      <button onclick={() => askDeletePassthrough(provider, policy)} class="text-xs text-(--error) hover:underline font-medium">{m.common_remove()}</button>
                                    </td>
                                  </tr>
                                {/each}
                              </tbody>
                            </table>
                          {:else}
                            <p class="text-sm text-(--text-secondary) py-2">{m.llm_no_paths()}</p>
                          {/if}

                          <FormError message={ptError} class="mb-3" />

                          {#if ptShowAdd}
                            <div class="flex items-center gap-2 mt-2">
                              <input
                                bind:value={passthroughNewPath[provider.id]}
                                placeholder="/v1/custom/path"
                                class="flex-1 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono focus:outline-hidden focus:border-(--accent) transition-colors"
                                onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter') handleCreatePassthrough(provider.id); }}
                              />
                              <button
                                onclick={() => handleCreatePassthrough(provider.id)}
                                disabled={!(passthroughNewPath[provider.id] ?? '').trim()}
                                class="btn-primary px-3 py-1.5 text-xs"
                              >
                                {m.common_save()}
                              </button>
                              <button
                                onclick={() => { const next = new Set(passthroughShowAdd); next.delete(provider.id); passthroughShowAdd = next; passthroughNewPath = { ...passthroughNewPath, [provider.id]: '' }; }}
                                class="px-3 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-xs font-medium transition-colors"
                              >
                                {m.common_cancel()}
                              </button>
                            </div>
                          {:else}
                            <button
                              onclick={() => { const next = new Set(passthroughShowAdd); next.add(provider.id); passthroughShowAdd = next; }}
                              class="mt-2 text-xs text-(--accent) hover:underline font-medium"
                            >
                              {m.llm_add_path()}
                            </button>
                          {/if}
                        {/if}
                      </div>
                    {/if}
                  </div>
              </div>
{/snippet}

<TabbedPage
  title={m.gateways_llm_title()}
  tabs={[{ id: 'downstream', label: m.llm_tab_downstream() }, { id: 'upstream', label: m.llm_tab_upstream() }, { id: 'passthrough', label: m.llm_tab_passthrough() }]}
  activeTab={tab.current}
  onTabChange={switchLlmTab}
>
  {#snippet actions()}
    {#if tab.current === 'upstream' || tab.current === 'passthrough'}
      <button onclick={() => (showWizard = true)} data-testid="add-server" class="btn-primary">{m.llm_add_server()}</button>
    {:else if tab.current === 'downstream'}
      <button onclick={() => showNewProvider = !showNewProvider} class="btn-primary">
        {showNewProvider ? m.common_cancel() : m.llm_new_downstream()}
      </button>
    {/if}
  {/snippet}

  {#snippet children(active: LlmTab)}
  <!-- ===== Downstream Tab ===== -->
  {#if active === 'downstream'}
    {#if showNewProvider}
      <div class="card p-5">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
          <label class="block text-xs text-(--text-secondary) mb-1.5 uppercase tracking-wider">{m.llm_provider_name()} <span class="text-(--error)">*</span>
            <input bind:value={newProviderName} placeholder={m.llm_provider_name_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
          </label>
          <label class="block text-xs text-(--text-secondary) mb-1.5 uppercase tracking-wider">{m.common_description()}
            <input bind:value={newProviderDesc} placeholder={m.llm_description_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
          </label>
        </div>
        <div class="mb-4">
          <span class="block text-xs text-(--text-secondary) mb-1.5 uppercase tracking-wider">{m.llm_icon()}</span>
          <div class="flex flex-wrap gap-1.5">
            {#each Object.entries(PROVIDER_ICONS) as [key, pi]}
              <button
                type="button"
                onclick={() => newProviderIcon = newProviderIcon === key ? '' : key}
                aria-pressed={newProviderIcon === key}
                class="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors border {newProviderIcon === key ? 'bg-(--accent)/15 border-(--accent) text-(--accent)' : 'bg-(--bg-primary) border-(--border) text-(--text-secondary) hover:text-(--text-primary)'}"
              >
                <ProviderIcon name={key} size="md" className="shrink-0" />
                {pi.name}
              </button>
            {/each}
          </div>
        </div>
        <FormError message={providerError} class="mb-4" />
        <button onclick={handleCreateProvider} disabled={creatingProvider || !newProviderName.trim()} class="btn-primary px-5">
          {creatingProvider ? m.common_creating() : m.llm_create_downstream()}
        </button>
      </div>
    {/if}


    {#if providerError && !showNewProvider && !editingProviderId}
      <FormError message={providerError} />
    {/if}

    {#if passthroughProviders.length > 0}
      <p class="text-xs text-(--text-secondary)" data-testid="passthrough-pointer">
        {passthroughProviders.length === 1 ? m.llm_passthrough_pointer_one() : m.llm_passthrough_pointer_other({ count: passthroughProviders.length })}
        <button type="button" onclick={() => switchLlmTab('passthrough')} class="text-(--accent) hover:underline font-medium">{m.llm_passthrough_tab()}</button>.
      </p>
    {/if}
    {#if downstreamView.skeleton}
      <Skeleton height="4rem" rounded="rounded-xl" />
    {:else if visibleDownstreamProviders.length === 0}
      <div class="card py-12 text-center">
        <p class="text-(--text-secondary)">{m.llm_no_downstream()}</p>
        <p class="text-sm text-(--text-secondary) mt-1">{m.llm_no_downstream_text()}</p>
      </div>
    {:else}
      <div class="max-w-sm">
        <FilterInput bind:value={downstreamFilter} placeholder={m.llm_filter_providers()} matchInfo={downstreamFilterInfo} />
      </div>
      <div class="space-y-4">
        {#each filteredDownstreamProviders as provider (provider.id)}
          <div class="card overflow-hidden hover:border-(--accent) transition-colors">
            <!-- Provider header -->
            <div class="flex items-center justify-between px-6 py-4">
              <button
                onclick={() => toggleProvider(provider.id)}
                aria-expanded={expandedProviderIds.has(provider.id)}
                class="flex items-center gap-3 text-left hover:opacity-80 transition-opacity"
              >
                <span class="inline-flex transition-transform {expandedProviderIds.has(provider.id) ? 'rotate-90' : ''}"><Icon name="chevronRight" tone="neutral" /></span>
                <ProviderIcon name={provider.icon || 'custom'} size="lg" className="text-(--text-secondary) shrink-0" />
                <div>
                  <span class="text-sm font-semibold text-(--text-primary)">{provider.name}</span>
                  {#if provider.description}
                    <span class="text-xs text-(--text-secondary) ml-2">{provider.description}</span>
                  {/if}
                </div>
                <span class="ml-2 px-2 py-0.5 text-[10px] font-mono rounded-full bg-(--bg-primary) text-(--text-secondary) border border-(--border)">{routeCountText(provider.route_count ?? 0)}</span>
                {#if provider.upstream_server_id}
                  <span class="ml-1 px-2 py-0.5 text-[10px] font-medium rounded-full bg-(--tag-blue-bg) text-(--tag-blue-text)">{m.llm_mirror()}</span>
                {/if}
              </button>
              <div class="flex items-center gap-2">
                <button onclick={() => openEditProvider(provider)} class="px-3 py-1.5 text-xs text-(--accent) hover:underline font-medium">{m.common_edit()}</button>
                <button onclick={() => openAddRoute(provider.id)} class="btn-primary px-3 py-1.5 text-xs">{m.llm_add_route_plus()}</button>
                <button onclick={() => handleDeleteProvider(provider.id)} class="px-3 py-1.5 text-xs text-(--error) hover:underline font-medium">{m.common_delete()}</button>
              </div>
            </div>

            <!-- Expanded content -->
            {#if expandedProviderIds.has(provider.id)}
              {@render providerBody(provider, routeMatchesDownstreamFilter)}
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  {/if}

  <!-- ===== Pass-through Tab ===== -->
  {#if active === 'passthrough'}
    <p class="text-sm text-(--text-secondary)">
      <RichText text={m.llm_passthrough_intro()} />
    </p>
    {#if providerError && !editingProviderId}
      <FormError message={providerError} />
    {/if}
    <!-- A card reads its server (switch, endpoint, Delete): both lists load first. -->
    {#if downstreamView.skeleton || configView.skeleton}
      <Skeleton variant="card" rounded="rounded-xl" />
    {:else if passthroughProviders.length === 0}
      <div class="card py-12 text-center">
        <p class="text-(--text-secondary)">{m.llm_no_passthrough()}</p>
        <p class="text-sm text-(--text-secondary) mt-1">{m.llm_no_passthrough_text()}</p>
      </div>
    {:else}
      <div class="space-y-4">
        {#each passthroughProviders as provider (provider.id)}
          {const server = $derived(serverOf(provider))}
          <div class="card overflow-hidden" data-testid="passthrough-card">
            <div class="flex flex-wrap items-center justify-between gap-3 px-6 py-4">
              <button onclick={() => togglePassthroughCard(provider.id)} aria-expanded={expandedPassthroughIds.has(provider.id)} class="flex items-center gap-3 text-left hover:opacity-80 transition-opacity">
                <span class="inline-flex transition-transform {expandedPassthroughIds.has(provider.id) ? 'rotate-90' : ''}"><Icon name="chevronRight" tone="neutral" /></span>
                <ProviderIcon name={provider.icon || server?.provider || 'custom'} size="lg" className="text-(--text-secondary) shrink-0" />
                <span class="text-sm font-semibold text-(--text-primary)">{provider.name}</span>
                <ByokBadge />
                {#if provider.is_builtin}
                  <span class="px-2 py-0.5 text-[10px] font-medium rounded-full bg-(--bg-primary) text-(--text-secondary) border border-(--border)" title={m.llm_builtin_title()}>{m.llm_builtin()}</span>
                {/if}
                <span class="px-2 py-0.5 text-[10px] font-mono rounded-full bg-(--bg-primary) text-(--text-secondary) border border-(--border)">{provider.route_count === 1 ? m.llm_count_overrides_one() : m.llm_count_overrides_other({ count: provider.route_count ?? 0 })}</span>
              </button>
              <div class="flex items-center gap-3">
                {#if server}
                  <Switch
                    size="sm"
                    checked={server.enabled}
                    label={m.llm_enable_name({ name: provider.name })}
                    save={() => toggleServerEnabled(server)}
                    data-testid="toggle-server-enabled"
                    title={server.enabled ? m.llm_passthrough_on_title() : m.llm_passthrough_off_title()}
                  />
                  <a href={thref(tenantSlug, `/gateways/llm/servers/${server.id}?tab=server`)} class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium" data-testid="edit-server" title={m.llm_server_link_title()}>{m.common_server()}</a>
                {/if}
                {#if !provider.is_builtin}
                  <button onclick={() => openEditProvider(provider)} class="text-xs text-(--accent) hover:underline font-medium" title={m.llm_provider_edit_title()}>{m.common_edit()}</button>
                {/if}
                <button onclick={() => openAddRoute(provider.id)} class="btn-primary px-3 py-1.5 text-xs">{m.llm_override_model_plus()}</button>
                {#if !provider.is_builtin}
                  <button onclick={() => deletePassThroughUnit(provider, server)} class="px-3 py-1.5 text-xs text-(--error) hover:underline font-medium" data-testid="delete-passthrough" title={m.llm_passthrough_delete_hint()}>{m.common_delete()}</button>
                {/if}
              </div>
            </div>
            <dl class="grid grid-cols-1 md:grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 px-6 pb-4 text-xs">
              <dt class="text-(--text-secondary)">{m.llm_server_col_endpoint()}</dt>
              <dd class="font-mono text-(--text-primary) break-all">{server?.upstream_url ?? '--'}</dd>
              <dt class="text-(--text-secondary)">{m.llm_api_format()}</dt>
              <dd>{#if server}<span class="px-1.5 py-0.5 rounded-sm font-medium bg-(--accent)/10 text-(--accent)">{formatUpstreamApiFormat(server.upstream_api_format)}</span>{:else}--{/if}</dd>
              <dt class="text-(--text-secondary)">{m.llm_granted_to()}</dt>
              <dd class="flex flex-wrap gap-1.5" data-testid="granted-to">
                {#each provider.granted_workspaces as w (w.id)}
                  <a href={thref(tenantSlug, `/workspaces/${w.id}?tab=access`)} class="px-2 py-0.5 rounded-full bg-(--bg-primary) border border-(--border) text-(--text-primary) hover:border-(--accent)">{w.name}</a>
                {:else}
                  <span class="text-(--text-secondary)">{m.llm_granted_none()}</span>
                {/each}
              </dd>
            </dl>
            {#if expandedPassthroughIds.has(provider.id)}
              {@render providerBody(provider, () => true)}
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  {/if}

  <!-- ===== Configuration Tab ===== -->
  {#if active === 'upstream'}
    {#if configView.skeleton}
      <Skeleton count={6} />
    {:else}

      <div class="max-w-sm">
        <FilterInput bind:value={upstreamFilter} placeholder={m.llm_filter_upstream()} matchInfo={upstreamFilterInfo} />
      </div>

      <!-- ===== Section 1: Servers ===== -->
      <section>
        <div class="mb-4">
          <h3 class="text-lg font-semibold text-(--text-primary)">{m.common_servers()}</h3>
          <p class="text-sm text-(--text-secondary) mt-1">{m.llm_servers_subtitle()}</p>
          {#if servers.length > orderedServers.length}
            <p class="text-xs text-(--text-secondary) mt-1">
              {m.llm_passthrough_servers_on()}
              <button type="button" onclick={() => switchLlmTab('passthrough')} class="text-(--accent) hover:underline font-medium">{m.llm_passthrough_tab()}</button>.
            </p>
          {/if}
        </div>

        {#if orderedServers.length === 0}
          <div class="card py-12 text-center">
            <p class="text-(--text-secondary)">{m.llm_no_servers()}</p>
            <p class="text-sm text-(--text-secondary) mt-1">{m.llm_no_servers_text()}</p>
          </div>
        {:else}
          <div class="card overflow-hidden">
            <table class="w-full">
              <thead>
                <tr class="border-b border-(--border) bg-(--bg-primary)/50">
                  <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_name()}</th>
                  <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_provider()}</th>
                  <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">URL</th>
                  <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_col_format()}</th>
                  <th class="px-5 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_models()}</th>
                  <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_col_autosync()}</th>
                  <th class="px-5 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
                </tr>
              </thead>
              <tbody>
                {#each filteredServers as server (server.id)}
                  {const models = $derived(modelsByServer[server.id] || [])}
                  {const srvPi = $derived(getProviderIcon(server.provider))}
                  {const st = $derived(syncStatus(server))}
                  <tr class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors">
                    <td class="px-5 py-3.5">
                      <div class="flex items-center gap-2">
                        <a href={thref(tenantSlug, `/gateways/llm/servers/${server.id}`)} class="font-semibold text-(--text-primary) hover:text-(--accent)" data-testid="server-link">{server.name}</a>
                        {#if !server.enabled}
                          <span class="px-1.5 py-0.5 rounded-sm text-xs font-medium bg-(--text-secondary)/15 text-(--text-secondary)">{m.common_disabled()}</span>
                        {/if}
                        {#if server.has_credential}
                          <span class="text-(--success) text-xs" title={m.llm_credential_configured()}>&#10003;</span>
                        {/if}
                      </div>
                    </td>
                    <td class="px-5 py-3.5">
                      <span class="inline-flex items-center gap-1.5 text-xs font-medium text-(--text-primary)">
                        <ProviderIcon name={server.provider} size="md" className="text-(--text-secondary) shrink-0" />
                        {srvPi.name}
                      </span>
                    </td>
                    <td class="px-5 py-3.5">
                      <span class="font-mono text-xs text-(--text-secondary)">
                        {#if server.upstream_url}{server.upstream_url}{:else}<span class="italic">{m.llm_url_default()}</span>{/if}
                      </span>
                      <!-- Always shown: a server HAS endpoints from the moment
                           it exists, and a link that appears only past the
                           second one keeps replicas a feature nobody finds. -->
                      <a href={thref(tenantSlug, `/gateways/llm/servers/${server.id}?tab=endpoints`)} class="ml-1 text-[10px] font-medium text-(--accent)" title={m.llm_replicas_title()}>{server.endpoint_count === 1 ? m.llm_count_endpoints_one() : m.llm_count_endpoints_other({ count: server.endpoint_count })}</a>
                      {#if server.health === 'degraded' || server.health === 'down'}
                        <span class="ml-1">
                          <StatusChip
                            {...SERVER_HEALTH[server.health]}
                            status={server.health}
                            title={serverHealthReason(server) ?? undefined}
                          />
                        </span>
                      {/if}
                    </td>
                    <td class="px-5 py-3.5">
                      <span class="px-1.5 py-0.5 rounded-sm text-xs font-medium bg-(--accent)/10 text-(--accent)">{formatUpstreamApiFormat(server.upstream_api_format)}</span>
                    </td>
                    <td class="px-5 py-3.5 text-right font-mono text-sm text-(--text-secondary)">{models.length}</td>
                    <td class="px-5 py-3.5">
                      <!-- The toggle shows wherever the worker may discover
                           (as on the server's page), so it can always be turned
                           off; Sync now and Review only where an ask can be
                           answered. The STATUS is shown whenever recorded. -->
                      {#if canModelSync(server)}
                        <div class="flex flex-col gap-1">
                          <Switch
                            size="sm"
                            checked={server.auto_sync_enabled}
                            label={m.llm_autosync_enable({ name: server.name })}
                            save={() => toggleAutoSync(server)}
                            title={server.auto_sync_enabled ? m.llm_autosync_on_title() : m.llm_autosync_off_title()}
                          />
                          {#if st}
                            <span class="text-[10px] {st.ok ? 'text-(--text-tertiary)' : 'text-(--error-text)'}" title={st.detail}>{st.label}</span>
                          {/if}
                        </div>
                      {:else if st}
                        <span class="text-[10px] {st.ok ? 'text-(--text-tertiary)' : 'text-(--error-text)'}" title={st.detail}>{st.label}</span>
                      {:else}
                        <span class="text-xs text-(--text-tertiary)">--</span>
                      {/if}
                    </td>
                    <td class="px-5 py-3.5 text-right">
                      <div class="flex items-center justify-end gap-3">
                        {#if canAskForModels(server)}
                          <button onclick={() => syncNow(server)} disabled={syncingNowId === server.id} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) whitespace-nowrap bg-(--accent)/5 hover:bg-(--accent)/10 px-2.5 py-1 rounded-md transition-colors disabled:opacity-50">{syncingNowId === server.id ? m.llm_syncing() : m.llm_sync_now()}</button>
                          <button onclick={() => openSync(server)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) transition-colors">{m.llm_review()}</button>
                        {/if}
                        {#if !server.enabled}
                          <button
                            onclick={() => toggleServerEnabled(server)}
                            data-testid="toggle-server-enabled"
                            title={m.llm_server_turn_on_title()}
                            class="text-xs font-medium px-2.5 py-1 rounded-md transition-colors text-(--accent) hover:text-(--accent-hover) bg-(--accent)/5 hover:bg-(--accent)/10"
                          >{m.common_enable()}</button>
                        {/if}
                        <a href={thref(tenantSlug, `/gateways/llm/servers/${server.id}?tab=server`)} class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium transition-colors" data-testid="edit-server">{m.common_edit()}</a>
                        <button onclick={() => confirmDeleteServer(server)} class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm font-medium transition-colors">{m.common_delete()}</button>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>

      <!-- ===== Section 2: Models (grouped by server) ===== -->
      <section>
        <div class="mb-4">
          <h3 class="text-lg font-semibold text-(--text-primary)">{m.common_models()}</h3>
          <p class="text-sm text-(--text-secondary) mt-1">{m.llm_models_subtitle()}</p>
        </div>

        {#if allModels.length === 0}
          <div class="card py-12 text-center">
            <p class="text-(--text-secondary)">{m.llm_no_models()}</p>
            <p class="text-sm text-(--text-secondary) mt-1">{m.llm_no_models_text()}</p>
          </div>
        {:else}
          <div class="space-y-4">
            {#each filteredServers as server (server.id)}
              {const models = $derived(modelsByServer[server.id] || [])}
              {const shownModels = $derived(filteredModelsByServer[server.id] ?? [])}
              {const msPi = $derived(getProviderIcon(server.provider))}
              {#if models.length > 0 || filteredServers.length <= 3}
                <div class="card overflow-hidden">
                  <!-- Server subheader -->
                  <div class="px-5 py-3 flex items-center gap-3 bg-(--bg-primary)/40 border-b border-(--border) cursor-pointer hover:bg-(--bg-elevated) transition-colors" onclick={() => toggleServer(server.id)} role="button" tabindex="0" aria-expanded={expandedServers.has(server.id)} onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleServer(server.id); } }}>
                    <span class="inline-flex transition-transform {expandedServers.has(server.id) ? 'rotate-90' : ''}"><Icon name="chevronRight" size="sm" tone="neutral" /></span>
                    <span class="font-medium text-(--text-primary) text-sm">{server.name}</span>
                    <span class="inline-flex items-center gap-1 text-xs font-medium text-(--text-secondary)">
                      <ProviderIcon name={server.provider} size="sm" className="shrink-0" />
                      {msPi.name}
                    </span>
                    <span class="text-xs text-(--text-secondary) ml-auto">{upstreamQuery ? m.llm_shown_of({ shown: shownModels.length, total: modelCountText(models.length) }) : modelCountText(models.length)}</span>
                    <!-- svelte-ignore a11y_click_events_have_key_events -->
                    <div onclick={(e: MouseEvent) => e.stopPropagation()} role="none" class="flex items-center gap-2">
                      {#if models.length > 0}
                        <button onclick={() => { bulkModelConfirm = { serverId: server.id, serverName: server.name, modelCount: models.length }; bulkModelError = ''; }} disabled={bulkModelUpdating} class="text-[10px] font-medium text-(--text-secondary) hover:text-(--error) px-2 py-1 rounded-sm border border-(--border) transition-colors disabled:opacity-50">{m.llm_disable_all()}</button>
                        <button onclick={() => handleBulkUpdateModels(server.id, true)} disabled={bulkModelUpdating} class="text-[10px] font-medium text-(--text-secondary) hover:text-(--success) px-2 py-1 rounded-sm border border-(--border) transition-colors disabled:opacity-50">{m.llm_enable_all()}</button>
                      {/if}
                      <button onclick={() => openAddModel(server.id)} class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium transition-colors ml-1">{m.llm_add_model_plus()}</button>
                    </div>
                  </div>

                  {#if expandedServers.has(server.id)}
                    {#if shownModels.length > 0}
                      {const pager = $derived(modelPagers.get(server.id)!)}
                      {const modelPageRows = $derived(shownModels.slice(pager.offset, pager.offset + pager.limit))}
                      <!-- `setServers` gives every listed server its pager. -->
                      <table class="w-full">
                        <thead>
                          <tr class="border-b border-(--border) bg-(--bg-primary)/20">
                            <th class="px-5 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_upstream_model()}</th>
                            <th class="px-5 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_context()}</th>
                            <th class="px-5 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_max_output()}</th>
                            <th class="px-5 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_col_format()}</th>
                            <th class="px-5 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_capabilities()}</th>
                            <th class="px-5 py-2.5 text-center text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_enabled()}</th>
                            <th class="px-5 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {#each modelPageRows as model (model.id)}
                              <tr class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors">
                                <td class="px-5 py-2.5">
                                  <span class="font-mono text-sm text-(--text-primary)">{model.upstream_model}</span>
                                  {#if model.model_type && model.model_type !== 'text'}
                                    <span class="ml-1.5 inline-flex px-1.5 py-0.5 rounded-sm text-[10px] font-medium {modelTypeBadgeClass(model.model_type)}">{modelTypeLabel(model.model_type)}</span>
                                  {/if}
                                </td>
                                <td class="px-5 py-2.5 text-right">
                                  {#if model.context_window}<span class="font-mono text-sm text-(--text-secondary)">{(model.context_window / 1000).toFixed(0)}k</span>
                                  {:else}<span class="text-sm text-(--text-secondary)">--</span>{/if}
                                </td>
                                <td class="px-5 py-2.5 text-right">
                                  {#if model.max_output_tokens}<span class="font-mono text-sm text-(--text-secondary)">{(model.max_output_tokens / 1000).toFixed(0)}k</span>
                                  {:else}<span class="text-sm text-(--text-secondary)">--</span>{/if}
                                </td>
                                <td class="px-5 py-2.5">
                                  <span class="px-1.5 py-0.5 rounded-sm text-xs font-medium bg-(--accent)/10 text-(--accent)">{formatUpstreamApiFormat(model.upstream_api_format)}</span>
                                </td>
                                <td class="px-5 py-2.5">
                                  <div class="flex flex-wrap gap-1">
                                    {#if model.resolved_supports_vision}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-teal-bg) text-(--success)">{m.llm_cap_vision()}</span>{/if}
                                    {#if model.resolved_supports_function_calling}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--warning-bg) text-(--warning)">{m.llm_cap_tools()}</span>{/if}
                                    {#if model.resolved_supports_reasoning}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-violet-bg) text-(--tag-violet-text)">{m.llm_cap_reasoning()}</span>{/if}
                                    {#if model.resolved_supports_caching}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-blue-bg) text-(--tag-blue-text)">{m.llm_cap_cache()}</span>{/if}
                                    {#if model.resolved_supports_audio_input}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-cyan-bg) text-(--tag-cyan-text)">{m.llm_cap_audio_in()}</span>{/if}
                                    {#if model.resolved_supports_audio_output}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-cyan-bg) text-(--tag-cyan-text)">{m.llm_cap_audio_out()}</span>{/if}
                                    {#if model.resolved_supports_video_input}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-pink-bg) text-(--tag-pink-text)">{m.llm_type_video()}</span>{/if}
                                    {#if model.resolved_supports_pdf_input}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-orange-bg) text-(--tag-orange-text)">{m.llm_cap_pdf()}</span>{/if}
                                    {#if model.resolved_supports_response_schema}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-teal-bg) text-(--tag-teal-text)">{m.llm_cap_schema()}</span>{/if}
                                    {#if !model.resolved_supports_system_messages}<span class="inline-block px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--error-bg) text-(--error)">{m.llm_cap_no_system()}</span>{/if}
                                  </div>
                                </td>
                                <td class="px-5 py-2.5 text-center">
                                  <Switch
                                    size="sm"
                                    checked={model.enabled}
                                    label={m.llm_enable_name({ name: model.upstream_model })}
                                    save={() => handleToggleModelEnabled(model)}
                                    title={model.enabled ? m.common_enabled() : m.common_disabled()}
                                  />
                                </td>
                                <td class="px-5 py-2.5 text-right">
                                  <div class="flex items-center justify-end gap-3">
                                    <button onclick={() => openPresetsModal(model)} class="text-xs text-(--text-secondary) hover:text-(--text-primary) font-medium transition-colors">{m.llm_presets()}</button>
                                    <button onclick={() => openEditModel(model)} class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium transition-colors">{m.common_edit()}</button>
                                    <button onclick={() => confirmDeleteModel(model)} class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm font-medium transition-colors">{m.common_delete()}</button>
                                  </div>
                                </td>
                              </tr>
                          {/each}
                        </tbody>
                      </table>
                      <!-- Only a server with more than one page carries the bar: most fit on one. -->
                      {#if pager.hasMore || pager.offset > 0}
                        <div class="px-5 pb-3">
                          <Pagination state={pager} onchange={() => {}} itemsShown={modelPageRows.length} />
                        </div>
                      {/if}
                    {:else if models.length > 0}
                      <div class="py-6 text-center text-sm text-(--text-secondary)">
                        {m.llm_no_model_matches({ filter: upstreamFilter.trim() })}
                      </div>
                    {:else}
                      <div class="py-6 text-center text-sm text-(--text-secondary)">
                        {m.llm_gw_server_no_models()}
                        <button onclick={() => openAddModel(server.id)} class="text-(--accent) hover:text-(--accent-hover) font-medium ml-1">{m.llm_add_one()}</button>
                        {m.llm_or()}
                        <button onclick={() => openSync(server)} class="text-(--accent) hover:text-(--accent-hover) font-medium">{m.llm_sync()}</button>
                      </div>
                    {/if}
                  {/if}
                </div>
              {/if}
            {/each}
          </div>
        {/if}
      </section>

      <!-- ===== Model Catalog Section ===== -->
      <section>
        <div class="flex justify-between items-center mb-6">
          <div>
            <h3 class="text-lg font-semibold text-(--text-primary)">{m.llm_catalog()}</h3>
            <p class="text-sm text-(--text-secondary) mt-1">{m.llm_catalog_subtitle()}</p>
          </div>
          <div class="flex gap-2 shrink-0">
            {#if seededCount > 0}
              <button onclick={() => { catalogBulkAction = 'remove-seeded'; catalogBulkError = ''; }} disabled={catalogBulkLoading} class="text-xs font-medium text-(--text-secondary) hover:text-(--text-primary) bg-(--bg-primary) hover:bg-(--bg-elevated) px-3 py-1.5 rounded-lg border border-(--border) transition-colors disabled:opacity-50">{m.llm_remove_seeded()}</button>
            {/if}
            <button onclick={() => { catalogBulkAction = 'reset'; catalogBulkError = ''; }} disabled={catalogBulkLoading} class="text-xs font-medium text-(--warning) hover:text-(--error) bg-(--bg-primary) hover:bg-(--bg-elevated) px-3 py-1.5 rounded-lg border border-(--border) transition-colors disabled:opacity-50">{m.common_reset()}</button>
            <button onclick={openAddCatalog} class="btn-primary">{m.llm_new_entry()}</button>
          </div>
        </div>

        {#if catalogView.skeleton}
          <Skeleton count={6} />
        {:else}
          <div class="card overflow-x-auto">
            <table class="w-full">
              <thead>
                <tr class="border-b border-(--border) bg-(--bg-primary)/50">
                  <th class="px-4 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_provider()}</th>
                  <th class="px-4 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_model()}</th>
                  <th class="px-4 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_applies_to()}</th>
                  <th class="px-4 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_prices()}</th>
                  <th class="px-4 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_context()}</th>
                  <th class="px-4 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_max_output()}</th>
                  <th class="px-4 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.llm_capabilities()}</th>
                  <th class="px-4 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
                </tr>
              </thead>
              <tbody>
                {#each catalogPageRows as entry (entry.id)}
                  {const prPi = $derived(getProviderIcon(entry.provider))}
                  <tr class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors group">
                    <td class="px-4 py-3">
                      <span class="inline-flex items-center gap-1.5 text-xs font-medium text-(--text-primary)">
                        <ProviderIcon name={entry.provider} size="md" className="text-(--text-secondary) shrink-0" />
                        {prPi.name}
                      </span>
                    </td>
                    <td class="px-4 py-3"><span class="font-mono text-sm text-(--text-primary)">{entry.model}</span></td>
                    <td class="px-4 py-3">
                      <span class="text-xs {entry.server_id ? 'text-(--text-primary)' : 'text-(--text-secondary)'}">
                        {entry.server_id ? (entry.server_name ?? m.llm_unknown_server()) : m.llm_all_servers()}
                      </span>
                    </td>
                    <td class="px-4 py-3 max-w-md">
                      {#if ratesAreEmpty(entry.rates)}
                        <span
                          class="text-xs text-(--warning-text)"
                          title={m.llm_no_price_title()}
                        >{m.llm_no_price()}</span>
                      {:else}
                        <span class="font-mono text-xs text-(--text-primary)">{formatRatesInline(entry.rates)}</span>
                      {/if}
                    </td>
                    <td class="px-4 py-3 text-right"><span class="font-mono text-sm text-(--text-secondary)">{entry.context_window != null ? formatTokens(entry.context_window) : '--'}</span></td>
                    <td class="px-4 py-3 text-right"><span class="font-mono text-sm text-(--text-secondary)">{entry.max_output_tokens != null ? formatTokens(entry.max_output_tokens) : '--'}</span></td>
                    <td class="px-4 py-3">
                      <div class="flex flex-wrap gap-1">
                        {#if entry.supports_vision}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-teal-bg) text-(--success)">{m.llm_cap_vision()}</span>{/if}
                        {#if entry.supports_function_calling}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--warning-bg) text-(--warning)">{m.llm_cap_tools()}</span>{/if}
                        {#if entry.supports_reasoning}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-violet-bg) text-(--tag-violet-text)">{m.llm_cap_reasoning()}</span>{/if}
                        {#if entry.supports_caching}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-blue-bg) text-(--tag-blue-text)">{m.llm_cap_cache()}</span>{/if}
                        {#if entry.supports_audio_input}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-cyan-bg) text-(--tag-cyan-text)">{m.llm_cap_audio_in()}</span>{/if}
                        {#if entry.supports_audio_output}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-cyan-bg) text-(--tag-cyan-text)">{m.llm_cap_audio_out()}</span>{/if}
                        {#if entry.supports_video_input}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-pink-bg) text-(--tag-pink-text)">{m.llm_type_video()}</span>{/if}
                        {#if entry.supports_pdf_input}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-orange-bg) text-(--tag-orange-text)">{m.llm_cap_pdf()}</span>{/if}
                        {#if entry.supports_response_schema}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--tag-teal-bg) text-(--tag-teal-text)">{m.llm_cap_schema()}</span>{/if}
                        {#if entry.supports_system_messages === false}<span class="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-(--error-bg) text-(--error)">{m.llm_cap_no_system()}</span>{/if}
                      </div>
                    </td>
                    <td class="px-4 py-3 text-right">
                      <div class="flex items-center justify-end gap-3">
                        <button onclick={() => openEditCatalog(entry)} class="text-xs text-(--accent) hover:text-(--accent-hover) transition-colors font-medium">{m.common_edit()}</button>
                        <button onclick={() => confirmDeleteCatalog(entry)} class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm transition-colors font-medium">{m.common_delete()}</button>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
            {#if filteredCatalog.length === 0 && catalog.length > 0}
              <div class="py-12 text-center">
                <p class="text-(--text-secondary)">{m.llm_catalog_no_match({ filter: upstreamFilter })}</p>
              </div>
            {:else if catalog.length === 0}
              <div class="py-12 text-center">
                <p class="text-(--text-secondary)">{m.llm_catalog_empty()}</p>
                <p class="text-sm text-(--text-secondary) mt-1">{m.llm_catalog_empty_text()}</p>
              </div>
            {/if}
          </div>
          <Pagination
            state={catalogPager}
            onchange={() => {}}
            itemsShown={catalogPageRows.length}
          />
        {/if}
      </section>
    {/if}
  {/if}
  {/snippet}
</TabbedPage>

<!-- Edit Provider Modal (Downstream and Pass-through cards) -->
{#if editingProviderId}
  <Modal open={true} title={m.llm_provider_edit()} onclose={() => editingProviderId = null}>
    <div class="space-y-4">
      <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_provider_name()} <span class="text-(--error)">*</span>
        <input bind:value={editProviderName} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
      </label>
      <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.common_description()}
        <input bind:value={editProviderDesc} placeholder={m.llm_description_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
      </label>
      <div>
        <span class="block text-xs text-(--text-secondary) mb-1.5 uppercase tracking-wider">{m.llm_icon()}</span>
        <div class="flex flex-wrap gap-1.5">
          {#each Object.entries(PROVIDER_ICONS) as [key, pi]}
            <button
              type="button"
              onclick={() => editProviderIcon = editProviderIcon === key ? '' : key}
              aria-pressed={editProviderIcon === key}
              class="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors border {editProviderIcon === key ? 'bg-(--accent)/15 border-(--accent) text-(--accent)' : 'bg-(--bg-primary) border-(--border) text-(--text-secondary) hover:text-(--text-primary)'}"
            >
              <ProviderIcon name={key} size="md" className="shrink-0" />
              {pi.name}
            </button>
          {/each}
        </div>
      </div>
      <FormError message={providerError} />
      <div class="flex gap-2 pt-2">
        <button onclick={handleSaveProvider} disabled={savingProvider || !editProviderName.trim()} class="btn-primary px-5">
          {savingProvider ? m.common_saving() : m.common_save()}
        </button>
        <button onclick={() => editingProviderId = null} class="px-5 py-2 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-medium">{m.common_cancel()}</button>
      </div>
    </div>
  </Modal>
{/if}

<!-- Route Modal -->
{#if showRouteModal}
  <Modal
    open={showRouteModal}
    title={routeIsOverride ? (editingRouteId ? m.llm_override_edit() : m.llm_override_add()) : editingRouteId ? m.llm_route_edit() : m.llm_route_add()}
    onclose={() => { showRouteModal = false; editingRouteId = null; }}
  >
    <div class="space-y-4">
      {#if routeIsOverride}
        <p class="text-xs text-(--text-secondary)">
          {m.llm_override_text()}
        </p>
      {/if}
      <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{routeIsOverride ? m.llm_override_model() : m.llm_alias()}
        <input bind:value={routeAlias} placeholder={m.llm_model_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
      </label>
      {#if routeIsOverride}
        <p class="-mt-2 text-xs text-(--text-secondary)">{m.llm_override_exact()}</p>
      {/if}
      <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{routeIsOverride ? m.llm_override_target() : m.common_server()}
        <SelectInput bind:value={routeServerId} class="mt-1"
          onchange={() => {
            // A model belongs to one server: a pick on another one goes.
            if (routeModel && allModels.find((m) => m.id === routeModel)?.server_id !== routeServerId) {
              routeModel = ''; routePresetId = ''; routePresets = [];
            }
          }}>
          <option value="">{m.llm_select_server()}</option>
          {#each routeDestinationServers as s}
            {const sPi = $derived(getProviderIcon(s.provider))}
            <option value={s.id}>{s.name} ({sPi.name})</option>
          {/each}
        </SelectInput>
      </label>
      <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.common_model()}
        <SelectInput bind:value={routeModel} class="mt-1" disabled={!routeServerId}
          onchange={() => { routePresetId = ''; routePresets = []; if (routeModel) void loadRoutePresets(routeModel); }}>
          <option value="">{m.llm_select_model()}</option>
          {#each allModels.filter(m => m.server_id === routeServerId) as m}
            <option value={m.id}>{m.upstream_model}</option>
          {/each}
        </SelectInput>
      </label>
      {#if routeDestinationKeyless}
        <Callout severity="warning" title={m.llm_keyless()}>
          <p class="text-xs" data-testid="override-keyless-warning">{m.llm_keyless_text()}</p>
        </Callout>
      {/if}
      <div class="grid grid-cols-2 gap-4">
        <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.common_priority()}
          <input bind:value={routePriority} type="number" min="0" max="1000" class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
        </label>
        <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_server_weight()}
          <input bind:value={routeWeight} type="number" min="0" max="100" class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
        </label>
      </div>
      <div class="grid grid-cols-2 gap-4">
        <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_preset()}
          <SelectInput bind:value={routePresetId} class="mt-1" disabled={!routeModel}>
            <option value="">{m.llm_default_preset()}</option>
            {#each routePresets.filter(p => !p.is_default) as p}
              <option value={p.id}>{p.name}</option>
            {/each}
          </SelectInput>
          <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-0.5 block">{m.llm_preset_help()}</span>
        </label>
        <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_client_window()}
          <input bind:value={routeClientCw} type="number" min="0" placeholder={m.llm_client_window_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary)" />
          <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-0.5 block">{m.llm_client_window_help()}</span>
        </label>
      </div>
      <div class="grid grid-cols-2 gap-4">
        <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_cache_preset()}
          <SelectInput bind:value={routeCachePresetId} class="mt-1">
            <option value="">{m.llm_no_cache()}</option>
            {#each cachePresets as cp}
              <option value={cp.id}>{cp.name} ({cacheModeLabel(cp.mode)})</option>
            {/each}
          </SelectInput>
          <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-0.5 block">{m.llm_cache_preset_help()}</span>
          {#if semanticNeedsEmbedding}
            <span class="mt-1 flex items-start gap-1.5 text-[10px] text-(--warning) font-normal normal-case tracking-normal">
              <Icon name="triangleAlert" size="xs" tone="warning" />
              <span>{m.llm_semantic_warning()}</span>
            </span>
          {/if}
        </label>
        <div class="block text-xs text-(--text-secondary) uppercase tracking-wider">
          {#if editingRouteId && routeCachePresetId}
            <span>{m.llm_cached_responses()}</span>
            <button type="button"
              onclick={() => editingRouteId && routeProviderId && handleFlushRouteCache(routeProviderId, editingRouteId)}
              class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) hover:border-(--accent) rounded-lg text-(--text-primary) text-sm transition-colors">
              {m.llm_flush_now()}
            </button>
            <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-0.5 block">{m.llm_flush_help()}</span>
          {/if}
        </div>
      </div>
      {#if editingRouteId && qosClasses.length > 0}
        <div>
          <span class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_allowed_classes()}</span>
          <ChipMultiSelect options={qosClasses.map((c) => ({ value: c.id, label: c.name }))} bind:selected={routeQosClassIds} />
          <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-1 block">
            {routeQosClassIds.length === 0
              ? m.llm_classes_all()
              : m.llm_classes_some()}
          </span>
        </div>
      {/if}
      <div class="grid grid-cols-2 gap-4">
        <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_client_tags()}
          <input bind:value={routeTags} type="text" placeholder={m.llm_tags_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary)" />
          <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-0.5 block"><RichText text={m.llm_client_tags_help()} codeClass="" /></span>
        </label>
        <label class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_default_tags()}
          <input bind:value={routeDefaultForTags} oninput={() => (routeConflictMsg = '')} type="text" placeholder={m.llm_tags_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary)" />
          <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-0.5 block"><RichText text={m.llm_default_tags_help()} codeClass="" /></span>
        </label>
      </div>
      {#if editingRouteId}
      <div>
        <span class="block text-xs text-(--text-secondary) uppercase tracking-wider">{m.llm_client_slots()}</span>
        <ChipMultiSelect options={CLIENT_SLOTS} bind:selected={routeClientSlots} />
        <span class="text-[10px] text-(--text-secondary) font-normal normal-case tracking-normal mt-1 block">
          <RichText text={m.llm_client_slots_help()} />{#each slotHolders as h (h.slot)}{' '}(<code>{h.alias}</code> {m.llm_slot_holds({ slot: h.slot })}){/each}.
          {m.llm_client_slots_pair()}
        </span>
      </div>
      {/if}
      <FormError message={routeError} />
      {#if routeConflictMsg}
        <Callout severity="warning" title={m.llm_default_taken()}>
          {routeConflictMsg} {m.llm_default_reassign_text()}
        </Callout>
      {/if}
      <div class="flex justify-end gap-2 pt-2">
        <button onclick={() => { showRouteModal = false; routeConflictMsg = ''; }} class="px-4 py-2 border border-(--border) rounded-lg text-sm text-(--text-secondary) hover:text-(--text-primary) transition-colors">{m.common_cancel()}</button>
        {#if routeConflictMsg}
          <button onclick={() => handleSaveRoute(true)} disabled={savingRoute} class="px-4 py-2 bg-(--warning) hover:bg-(--warning)/85 rounded-lg text-(--warning-fg) text-sm font-medium disabled:opacity-50 transition-colors">
            {savingRoute ? m.common_saving() : m.llm_default_reassign()}
          </button>
        {:else}
          <button onclick={() => handleSaveRoute()} disabled={savingRoute} class="btn-primary">
            {savingRoute ? m.common_saving() : editingRouteId ? m.llm_update() : m.common_create()}
          </button>
        {/if}
      </div>
    </div>
  </Modal>
{/if}

<!-- ===== Model Presets Modal ===== -->
{#if showPresetsModal && presetsModel}
  <Modal open={showPresetsModal} title={m.llm_presets_of({ model: presetsModel.upstream_model })} onclose={() => { showPresetsModal = false; presetsModel = null; }} maxWidth="max-w-6xl">
    <div class="space-y-4">
      <p class="text-xs text-(--text-secondary)">
        {m.llm_presets_intro()}
      </p>

      {#if showPresetForm}
        {#key editingPreset?.id ?? 'new'}
          <PresetEditor
            modelId={presetsModel.id}
            preset={editingPreset}
            vllm={servers.find((s) => s.id === presetsModel?.server_id)?.provider === 'vllm'}
            onsaved={presetSaved}
            oncancel={() => { showPresetForm = false; editingPreset = null; }}
          />
        {/key}
      {:else}
        <div class="flex justify-end">
          <button onclick={openAddPreset} class="btn-primary px-3 py-1.5">{m.llm_add_preset_plus()}</button>
        </div>
      {/if}

      {#if presetsLoading}
        <Skeleton height="3.5rem" rounded="rounded-lg" />
      {:else if presetsList.length === 0}
        <div class="py-6 text-center text-sm text-(--text-secondary)">{m.llm_no_presets()}</div>
      {:else}
        <div class="border border-(--border) rounded-lg divide-y divide-(--border)">
          {#each presetsList as preset}
            <div class="flex items-center gap-3 px-4 py-2.5">
              <div class="min-w-0 flex-1">
                <div class="flex items-center gap-2">
                  <span class="text-sm font-medium text-(--text-primary) truncate">{preset.name}</span>
                  {#if preset.is_default}<TagBadge color="teal">{m.llm_url_default()}</TagBadge>{/if}
                </div>
                <span class="text-[11px] text-(--text-secondary) font-mono truncate block">{presetSummary(preset.settings)}</span>
                <span class="text-[11px] text-(--text-tertiary) block">{postureSummary(preset)}</span>
              </div>
              <div class="flex items-center gap-3 shrink-0">
                {#if !preset.is_default}
                  <button onclick={() => setDefaultPreset(preset)} class="text-xs text-(--text-secondary) hover:text-(--text-primary) font-medium transition-colors">{m.llm_set_default()}</button>
                {/if}
                <button onclick={() => openEditPreset(preset)} class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium transition-colors">{m.common_edit()}</button>
                {#if !preset.is_default}
                  <button onclick={() => deletePreset(preset)} class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm font-medium transition-colors">{m.common_delete()}</button>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  </Modal>
{/if}

<!-- ===== Model Modal (Add / Edit) ===== -->
<Modal open={showModelModal} title={editingModelData ? m.llm_model_edit() : m.llm_model_add()} onclose={() => { showModelModal = false; editingModelData = null; }} maxWidth="max-w-2xl">
  <div class="space-y-5">
    <!-- General section -->
    <div class="space-y-4">
      <h4 class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider">{m.llm_general()}</h4>
      <div class="grid grid-cols-2 gap-4">
        <div class="col-span-2">
          <label class="block text-xs text-(--text-secondary)">{m.llm_upstream_model()} {#if !editingModelData}<span class="text-(--error)">*</span>{/if}
            <input bind:value={modelModalForm.upstream_model} disabled={!!editingModelData} placeholder={m.llm_model_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary) focus:outline-hidden focus:border-(--accent) transition-colors disabled:opacity-50" />
          </label>
        </div>
        <label class="block text-xs text-(--text-secondary)">{m.llm_context_window()}
          <input bind:value={modelModalForm.context_window} type="number" placeholder={m.llm_window_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary) focus:outline-hidden focus:border-(--accent)" />
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.llm_max_output_tokens()}
          <input bind:value={modelModalForm.max_output_tokens} type="number" placeholder={m.llm_max_output_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary) focus:outline-hidden focus:border-(--accent)" />
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.llm_model_protocol()}
          <SelectInput bind:value={modelModalForm.upstream_api_format} class="mt-1">
            <option value="">{m.llm_same_as_server()}</option>
            {#each UPSTREAM_FORMATS as f}<option value={f.value}>{f.label}</option>{/each}
          </SelectInput>
          {#if modelModalForm.upstream_api_format === '' && modelServerFormat}
            <span class="block mt-1">{m.llm_server_uses({ protocol: modelServerFormat })}</span>
          {/if}
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.llm_media_type()}
          <SelectInput bind:value={modelModalForm.model_type} class="mt-1">
            <option value="">{m.common_auto()}</option>
            {#each MODEL_TYPES as mt}<option value={mt}>{modelTypeLabel(mt)}</option>{/each}
          </SelectInput>
        </label>
      </div>
      <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
        <input type="checkbox" bind:checked={modelModalForm.enabled} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" />
        {m.common_enabled()}
      </label>
      <!-- Inherited catalog entry — capabilities/pricing left to "Inherit" resolve
           from this entry (explicit link, else auto-matched by name). -->
      <div class="space-y-1.5">
        <span class="flex items-center gap-1.5 text-xs text-(--text-secondary)">
          {m.llm_inherited_model()}
          <HelpTooltip body={m.llm_inherited_model_help()} />
          {#if editingModelData}
            {#if editingModelData.catalog_model_id}
              <TagBadge color="violet" title={m.llm_linked_title()}>{m.llm_linked()}</TagBadge>
            {:else if editingModelData.resolved_catalog_model_id}
              <TagBadge color="teal" title={m.llm_auto_matched_title()}>{m.llm_auto_matched()}</TagBadge>
            {:else}
              <TagBadge color="neutral" title={m.llm_no_match_title()}>{m.llm_no_match()}</TagBadge>
            {/if}
          {/if}
        </span>
        <EntityPicker label={m.llm_inherited_model()} search={searchCatalog} value={selectedCatalog} onselect={onSelectCatalog} placeholder={m.llm_catalog_search()} emptyText={m.llm_catalog_none()} />
        {#if selectedCatalog}
          <p class="text-[10px] text-(--text-secondary)">{m.llm_inheriting_from()} <span class="font-mono text-(--text-tertiary)">{selectedCatalog.label}</span></p>
        {/if}
      </div>
    </div>

    <!-- Pricing section -->
    <div class="border border-(--border) rounded-lg overflow-hidden">
      <!-- svelte-ignore a11y_click_events_have_key_events -->
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="flex items-center gap-2 w-full px-4 py-2.5 text-left hover:bg-(--bg-elevated) transition-colors cursor-pointer" onclick={() => modelPricingOpen = !modelPricingOpen}>
        <button type="button" aria-expanded={modelPricingOpen} aria-label={m.llm_toggle_pricing()} onclick={(e) => { e.stopPropagation(); modelPricingOpen = !modelPricingOpen; }} class="-m-1 p-1 rounded-sm text-(--text-secondary) hover:text-(--text-primary)">
          <span class="inline-flex transition-transform {modelPricingOpen ? 'rotate-90' : ''}"><Icon name="chevronRight" size="sm" tone="neutral" /></span>
        </button>
        <span class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider">{m.llm_pricing()}</span>
      </div>
      {#if modelPricingOpen}
        <div class="px-4 pb-4">
          <RatesEditor
            bind:form={modelRates}
            resolved={editingModelData?.resolved_rates}
            source={modelSource(MODEL_PRICE_FIELDS[0])}
            idPrefix="model-rates"
          />
        </div>
      {/if}
    </div>

    <!-- Content Modalities section -->
    <div class="border border-(--border) rounded-lg overflow-hidden">
      <!-- svelte-ignore a11y_click_events_have_key_events -->
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="flex items-center gap-2 w-full px-4 py-2.5 text-left hover:bg-(--bg-elevated) transition-colors cursor-pointer" onclick={() => modelCapabilitiesOpen = !modelCapabilitiesOpen}>
        <button type="button" aria-expanded={modelCapabilitiesOpen} aria-label={m.llm_toggle_capabilities()} onclick={(e) => { e.stopPropagation(); modelCapabilitiesOpen = !modelCapabilitiesOpen; }} class="-m-1 p-1 rounded-sm text-(--text-secondary) hover:text-(--text-primary)">
          <span class="inline-flex transition-transform {modelCapabilitiesOpen ? 'rotate-90' : ''}"><Icon name="chevronRight" size="sm" tone="neutral" /></span>
        </button>
        <span class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider">{m.llm_capabilities()}</span>
      </div>
      {#if modelCapabilitiesOpen}
        <div class="px-4 pb-4 space-y-4">
          <p class="text-[10px] text-(--text-secondary)">{m.llm_capabilities_help()}</p>
          <div>
            <h5 class="text-[10px] font-medium text-(--text-secondary) uppercase tracking-wider mb-2">{m.llm_modalities()}</h5>
            <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <CapabilityInheritSelect label={m.llm_vision()} bind:value={modelModalForm.supports_vision} inheritedOn={editingModelData?.resolved_supports_vision} source={modelSource('supports_vision')} />
              <CapabilityInheritSelect label={m.llm_audio_input()} bind:value={modelModalForm.supports_audio_input} inheritedOn={editingModelData?.resolved_supports_audio_input} source={modelSource('supports_audio_input')} />
              <CapabilityInheritSelect label={m.llm_audio_output()} bind:value={modelModalForm.supports_audio_output} inheritedOn={editingModelData?.resolved_supports_audio_output} source={modelSource('supports_audio_output')} />
              <CapabilityInheritSelect label={m.llm_video_input()} bind:value={modelModalForm.supports_video_input} inheritedOn={editingModelData?.resolved_supports_video_input} source={modelSource('supports_video_input')} />
              <CapabilityInheritSelect label={m.llm_pdf_input()} bind:value={modelModalForm.supports_pdf_input} inheritedOn={editingModelData?.resolved_supports_pdf_input} source={modelSource('supports_pdf_input')} />
            </div>
          </div>
          <div>
            <h5 class="text-[10px] font-medium text-(--text-secondary) uppercase tracking-wider mb-2">{m.llm_features()}</h5>
            <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <CapabilityInheritSelect label={m.llm_function_calling()} bind:value={modelModalForm.supports_function_calling} inheritedOn={editingModelData?.resolved_supports_function_calling} source={modelSource('supports_function_calling')} />
              <CapabilityInheritSelect label={m.llm_preset_knob_reasoning()} bind:value={modelModalForm.supports_reasoning} inheritedOn={editingModelData?.resolved_supports_reasoning} source={modelSource('supports_reasoning')} hint={reasoningInheritHint} />
              <CapabilityInheritSelect label={m.llm_caching()} bind:value={modelModalForm.supports_caching} inheritedOn={editingModelData?.resolved_supports_caching} source={modelSource('supports_caching')} />
              <CapabilityInheritSelect label={m.llm_response_schema()} bind:value={modelModalForm.supports_response_schema} inheritedOn={editingModelData?.resolved_supports_response_schema} source={modelSource('supports_response_schema')} />
              <CapabilityInheritSelect label={m.llm_system_messages()} bind:value={modelModalForm.supports_system_messages} inheritedOn={editingModelData?.resolved_supports_system_messages} source={modelSource('supports_system_messages')} />
            </div>
          </div>
          <div>
            <h5 class="text-[10px] font-medium text-(--text-secondary) uppercase tracking-wider mb-2">{m.dash_card_reliability()}</h5>
            <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <CapabilityInheritSelect label={m.llm_self_healing()} bind:value={modelModalForm.healing_enabled} />
            </div>
            <p class="text-[10px] text-(--text-secondary) mt-1.5">{m.llm_self_healing_help()}</p>
          </div>
        </div>
      {/if}
    </div>

    <FormError message={modelError} />
    <div class="flex gap-3">
      <button onclick={handleSaveModel} disabled={savingModel || (!editingModelData && !modelModalForm.upstream_model)} class="btn-primary px-5 flex items-center gap-2">
        {#if savingModel}<Spinner />{/if}
        {editingModelData ? m.llm_model_update() : m.llm_model_add()}
      </button>
      <button onclick={() => { showModelModal = false; editingModelData = null; }} class="px-5 py-2 border border-(--border) rounded-lg text-(--text-secondary) text-sm hover:text-(--text-primary) transition-colors">{m.common_cancel()}</button>
    </div>
  </div>
</Modal>

<!-- ===== Catalog Modal (Add / Edit) ===== -->
<Modal open={showCatalogModal} title={editingCatalogData ? m.llm_entry_edit() : m.llm_entry_add()} onclose={() => { showCatalogModal = false; editingCatalogData = null; }} maxWidth="max-w-3xl">
  <div class="space-y-5">
    <!-- Identity -->
    <div>
      <h4 class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider mb-3">{m.llm_identity()}</h4>
      <div class="grid grid-cols-4 gap-4">
        <label class="block text-xs text-(--text-secondary)">{m.llm_applies_to()}
          <SelectInput bind:value={catalogModalForm.server_id} disabled={!!editingCatalogData} class="mt-1">
            <option value="">{m.llm_all_servers()}</option>
            {#each servers as s}<option value={s.id}>{s.name}</option>{/each}
          </SelectInput>
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.common_provider()}
          <SelectInput bind:value={catalogModalForm.provider} disabled={!!editingCatalogData} class="mt-1">
            {#each PROVIDER_DEFAULTS as p}<option value={p.value}>{p.label}</option>{/each}
          </SelectInput>
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.common_model()}
          <input bind:value={catalogModalForm.model} disabled={!!editingCatalogData} placeholder={m.llm_model_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm disabled:opacity-50 placeholder:text-(--text-secondary)" />
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.common_type()}
          <SelectInput bind:value={catalogModalForm.model_type} class="mt-1">
            <option value="">{m.common_auto()}</option>
            {#each MODEL_TYPES as mt}<option value={mt}>{modelTypeLabel(mt)}</option>{/each}
          </SelectInput>
        </label>
      </div>
      <p class="text-[10px] text-(--text-secondary) mt-2">
        {m.llm_entry_scope_help()}
      </p>
    </div>

    <!-- Context -->
    <div>
      <h4 class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider mb-3">{m.llm_context()}</h4>
      <div class="grid grid-cols-3 gap-4">
        <label class="block text-xs text-(--text-secondary)">{m.llm_context_window()}
          <input bind:value={catalogModalForm.context_window} type="number" placeholder={m.llm_window_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary)" />
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.llm_max_output_tokens()}
          <input bind:value={catalogModalForm.max_output_tokens} type="number" placeholder={m.llm_max_output_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary)" />
        </label>
        <label class="block text-xs text-(--text-secondary)">{m.llm_vector_size()}
          <input bind:value={catalogModalForm.output_vector_size} type="number" placeholder={m.llm_vector_placeholder()} class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm placeholder:text-(--text-secondary)" />
        </label>
      </div>
    </div>

    <!-- Price list — the catalog is the root of the ladder, so there is no
         inherit toggle: this entry owns its prices outright. -->
    <div>
      <RatesEditor bind:form={catalogRates} inheritable={false} idPrefix="catalog-rates" />
      <p class="text-[10px] text-(--text-secondary) mt-2">
        {m.llm_entry_prices_help()}
      </p>
    </div>

    <!-- Capabilities -->
    <div>
      <h4 class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider mb-3">{m.llm_capabilities()}</h4>
      <div class="grid grid-cols-2 sm:grid-cols-5 gap-x-4 gap-y-2">
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_vision} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_vision()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_function_calling} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.common_tools()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_reasoning} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_preset_knob_reasoning()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_caching} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_caching()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_response_schema} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_schema()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_system_messages} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_system_msgs()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_audio_input} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_audio_in()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_audio_output} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_audio_out()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_video_input} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_video_in()}
        </label>
        <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary) cursor-pointer">
          <input type="checkbox" bind:checked={catalogModalForm.supports_pdf_input} class="rounded-sm border-(--border) text-(--accent) focus:ring-(--accent)" /> {m.llm_pdf_in()}
        </label>
      </div>
    </div>

    <FormError message={catalogError} />
    <div class="flex gap-3">
      <button onclick={handleSaveCatalog} disabled={!editingCatalogData && !catalogModalForm.model} class="btn-primary px-5">{editingCatalogData ? m.llm_entry_update() : m.llm_entry_create()}</button>
      <button onclick={() => { showCatalogModal = false; editingCatalogData = null; }} class="px-5 py-2 border border-(--border) rounded-lg text-(--text-secondary) text-sm hover:text-(--text-primary) transition-colors">{m.common_cancel()}</button>
    </div>
  </div>
</Modal>

<ConfirmDialog
  open={pendingDelete !== null}
  title={pendingDelete?.title}
  message={pendingDelete?.message ?? ''}
  confirmLabel={pendingDelete?.confirmLabel}
  destructive
  onconfirm={confirmPendingDelete}
  oncancel={() => (pendingDelete = null)}
/>

<ImpactModal
  open={impactModal.open}
  title={impactModal.title}
  message={impactModal.message}
  affectedKeys={impactModal.affectedKeys}
  affectedUsers={impactModal.affectedUsers}
  confirmLabel={impactModal.confirmLabel}
  onconfirm={impactModal.onconfirm}
  oncancel={() => impactModal.open = false}
/>
