/**
 * What the LLM gateway page has read: its servers and models, its downstream
 * providers with their routes, the catalog, and the choices of a route's form. Read
 * once for every tab. Only the latest read of each lands: one asked for before a save
 * never puts the old state back after it.
 */
import { adminApi } from '#lib/api-client.js';
import { extractError, fetchAllPages } from '#lib/api-helpers.js';
import type { CatalogEntry, DownstreamProvider, DownstreamRoute, ModelResponse, ServerResponse } from '#lib/api-types.js';
import type { components } from '#lib/generated/api-types.js';
import { LatestRead } from '#lib/latestRead.js';
import { m } from '#lib/paraglide/messages.js';
import { toast } from '#lib/toast.svelte.js';

type Schemas = components['schemas'];
export type CachePreset = Schemas['CachePreset'];
export type AliasCollision = Schemas['AliasCollision'];
export type QosClass = Pick<Schemas['QosClass'], 'id' | 'name'>;

/** One read of the page: whether it was ever answered, and why the last one failed. */
class Read {
  done = $state(false);
  error = $state('');
  #latest = new LatestRead();

  /** The skeleton stands for a first read only: a later one keeps what is shown. */
  get loading(): boolean {
    return !this.done && !this.error;
  }

  async run<T>(fetch: () => Promise<T>, land: (answer: T) => void): Promise<void> {
    const landed = this.#latest.begin(null);
    try {
      const answer = await fetch();
      if (!landed()) return;
      land(answer);
      this.done = true;
      this.error = '';
    } catch (e: unknown) {
      if (landed()) this.error = extractError(e);
    }
  }

  /** A save was just answered: a read already under way is older than it. */
  outdate(): void {
    this.#latest.begin(null);
  }
}

export class LlmGateway {
  servers = $state<ServerResponse[]>([]);
  models = $state<ModelResponse[]>([]);
  readonly config = new Read();

  providers = $state<DownstreamProvider[]>([]);
  collisions = $state<AliasCollision[]>([]);
  readonly downstream = new Read();
  #routes = $state<DownstreamRoute[]>([]);

  catalog = $state<CatalogEntry[]>([]);
  readonly catalogRead = new Read();

  cachePresets = $state<CachePreset[]>([]);
  readonly cachePresetsRead = new Read();
  qosClasses = $state<QosClass[]>([]);
  readonly qosClassesRead = new Read();
  /** Whether a model that turns text into vectors is set for the cache. True until a
   *  read says otherwise, so a failed one never warns about a model that is there. */
  embeddingConfigured = $state(true);

  readonly routesByProvider = $derived(Map.groupBy(this.#routes, (r) => r.provider_id));
  readonly modelsByServer = $derived(Map.groupBy(this.models, (model) => model.server_id));

  routesOf(providerId: string): DownstreamRoute[] {
    return this.routesByProvider.get(providerId) ?? [];
  }

  modelsOf(serverId: string): ModelResponse[] {
    return this.modelsByServer.get(serverId) ?? [];
  }

  serverOf(provider: DownstreamProvider): ServerResponse | null {
    return this.servers.find((s) => s.id === provider.upstream_server_id) ?? null;
  }

  loadConfig(): Promise<void> {
    return this.config.run(
      () =>
        Promise.all([
          fetchAllPages<ServerResponse>((offset, limit) => adminApi.GET('/api/v1/admin/servers', { params: { query: { offset, limit } } })),
          fetchAllPages<ModelResponse>((offset, limit) => adminApi.GET('/api/v1/admin/models', { params: { query: { offset, limit } } })),
        ]),
      ([servers, models]) => {
        this.servers = servers;
        this.models = models;
      },
    );
  }

  loadDownstream(): Promise<void> {
    return this.downstream.run(
      () =>
        Promise.all([
          fetchAllPages<DownstreamProvider>((offset, limit) => adminApi.GET('/api/v1/admin/downstream-providers', { params: { query: { offset, limit } } })),
          fetchAllPages<DownstreamRoute>((offset, limit) => adminApi.GET('/api/v1/admin/downstream-routes', { params: { query: { offset, limit } } })),
          adminApi.GET('/api/v1/admin/downstream-routes/collisions'),
        ]),
      ([providers, routes, collisions]) => {
        this.providers = providers;
        this.#routes = routes;
        // The lists stand without it: the warning that was shown stays.
        if (collisions.data) this.collisions = collisions.data.collisions;
        else toast.error(m.llm_collisions_load_failed(), { body: extractError(collisions.error) });
      },
    );
  }

  loadCatalog(): Promise<void> {
    return this.catalogRead.run(
      () => fetchAllPages<CatalogEntry>((offset, limit) => adminApi.GET('/api/v1/admin/catalog', { params: { query: { offset, limit } } })),
      (entries) => (this.catalog = entries),
    );
  }

  /** What a route's form offers beside servers and models. */
  async loadRouteChoices(): Promise<void> {
    await Promise.all([
      this.cachePresetsRead.run(
        () => fetchAllPages<CachePreset>((offset, limit) => adminApi.GET('/api/v1/admin/cache-presets', { params: { query: { offset, limit } } })),
        (presets) => (this.cachePresets = presets),
      ),
      this.qosClassesRead.run(
        () => fetchAllPages<QosClass>((offset, limit) => adminApi.GET('/api/v1/admin/qos-classes', { params: { query: { offset, limit } } })),
        (classes) => (this.qosClasses = classes),
      ),
      adminApi.GET('/api/v1/admin/settings/cache').then(({ data }) => {
        if (data) this.embeddingConfigured = !!data.embedding_alias;
      }),
    ]);
  }

  /** Every list the page shows. */
  async loadAll(): Promise<void> {
    await Promise.all([this.loadConfig(), this.loadCatalog(), this.loadDownstream(), this.loadRouteChoices()]);
  }

  /** A server as its own save answered it. */
  serverSaved(saved: ServerResponse): void {
    this.config.outdate();
    this.downstream.outdate();
    this.servers = this.servers.map((s) => (s.id === saved.id ? saved : s));
    this.providers = this.providers.map((p) => (p.upstream_server_id === saved.id ? { ...p, enabled: saved.enabled } : p));
    // Its first read was one of those: nothing would end the skeleton.
    if (!this.downstream.done) void this.loadDownstream();
  }
}
