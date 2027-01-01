<script lang="ts">
  // The models of each server. A route points at one of them, so it must exist here first.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { ModelResponse, ServerResponse } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import { getProvider } from '#lib/generated/providers.js';
  import { canAskForModels } from '#lib/server-form.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import type { SvelteSet } from 'svelte/reactivity';
  import type { LlmGateway } from './llmGateway.svelte.js';
  import { modelsText } from './names.js';
  import ServerModels from './ServerModels.svelte';

  interface Props {
    gateway: LlmGateway;
    servers: ServerResponse[];
    filter: string;
    /** The models of a server the filter keeps. */
    matching: (server: ServerResponse) => ModelResponse[];
    open: SvelteSet<string>;
    onreview: (server: ServerResponse) => void;
    /** `null` adds one. */
    onmodel: (server: ServerResponse, model: ModelResponse | null) => void;
    onpresets: (server: ServerResponse, model: ModelResponse) => void;
  }
  let { gateway, servers, filter, matching, open, onreview, onmodel, onpresets }: Props = $props();

  // Among many servers, those without a model only lengthen the list; until there is a
  // first model, each of them is where one is added.
  const shown = $derived(servers.filter((s) => gateway.modelsOf(s.id).length > 0 || servers.length <= 3 || gateway.models.length === 0));
  let updating = $state<string | null>(null);

  async function setAll(server: ServerResponse, enabled: boolean) {
    const count = gateway.modelsOf(server.id).length;
    if (!enabled) {
      const yes = await ask({
        title: m.llm_disable_all_title(),
        message: `${m.llm_disable_all_text({ count, server: server.name })} ${m.llm_disable_all_effect()}`,
        confirmLabel: m.llm_disable_all(),
        destructive: true,
      });
      if (!yes) return;
    }
    updating = server.id;
    const { error } = await adminApi.POST('/api/v1/admin/models/actions/bulk-update', { body: { server_id: server.id, enabled } });
    updating = null;
    if (error) {
      toast.error(enabled ? m.llm_enable_all_failed() : m.llm_disable_all_failed(), { body: extractError(error) });
      return;
    }
    toast.success(enabled ? m.llm_models_enabled({ server: server.name }) : m.llm_models_disabled({ server: server.name }));
    await gateway.loadConfig();
  }
</script>

<section class="space-y-3">
  <div>
    <h2 class="text-base font-semibold text-(--text-primary)">{m.common_models()}</h2>
    <p class="text-xs text-(--text-secondary)">{m.llm_models_subtitle()}</p>
  </div>

  <!-- A failed read is said once, by the servers above: both come from it. -->
  {#if !gateway.config.error}
    <ListCard
      loading={gateway.config.loading}
      empty={shown.length === 0}
      emptyTitle={filter ? m.llm_models_no_match({ filter }) : m.llm_no_models()}
      emptyBody={filter ? undefined : m.llm_no_models_no_server()}
      label={m.common_models()}
    >
      {#each shown as server (server.id)}
        {const total = $derived(gateway.modelsOf(server.id).length)}
        {const kept = $derived(matching(server))}
        <ListRow
          testid="models-of-server"
          name={server.name}
          expanded={open.has(server.id)}
          ontoggle={() => (open.has(server.id) ? open.delete(server.id) : open.add(server.id))}
        >
          {#snippet badges()}
            <span class="inline-flex items-center gap-1.5 text-xs text-(--text-secondary)">
              <ProviderIcon name={server.provider} size="md" className="shrink-0" />
              {getProvider(server.provider).name}
            </span>
          {/snippet}
          {#snippet figures()}<span>{filter ? m.llm_shown_of({ shown: kept.length, total: modelsText(total) }) : modelsText(total)}</span>{/snippet}
          {#snippet actions()}
            <button type="button" onclick={() => onmodel(server, null)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.llm_add_model_plus()}</button>
            <RowMenu
              name={m.llm_models_of({ server: server.name })}
              busy={updating === server.id ? m.common_saving() : undefined}
              actions={total === 0
                ? []
                : [
                    { label: m.llm_enable_all(), run: () => void setAll(server, true), disabled: updating !== null },
                    { label: m.llm_disable_all(), run: () => void setAll(server, false), disabled: updating !== null, danger: true },
                  ]}
            />
          {/snippet}
          {#snippet details()}
            <ServerModels
              models={kept}
              filter={total > 0 ? filter : ''}
              serverName={server.name}
              onadd={() => onmodel(server, null)}
              onreview={canAskForModels(server) ? () => onreview(server) : undefined}
              onedit={(model) => onmodel(server, model)}
              onpresets={(model) => onpresets(server, model)}
              onchanged={() => gateway.loadConfig()}
            />
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  {/if}
</section>
