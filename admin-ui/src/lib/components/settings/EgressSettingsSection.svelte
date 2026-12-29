<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onMount } from 'svelte';

  type Egress = components['schemas']['EgressSettings'];
  type Surface = Extract<keyof Egress, string>;

  const SURFACES: { id: Surface; label: string; hint: string }[] = [
    { id: 'llm', label: 'LLM providers', hint: 'Gateway requests to a provider, liveness checks, model discovery, replica endpoints.' },
    { id: 'mcp', label: 'MCP servers', hint: 'Upstream MCP servers and their OAuth endpoints.' },
    { id: 'a2a', label: 'A2A agents', hint: 'Upstream agents and their agent cards.' },
    { id: 'oidc', label: 'Identity providers', hint: 'OpenID Connect issuers: discovery, signing keys, token exchange.' },
    { id: 'extensions', label: 'Extensions', hint: 'The web search backend and the guardrail classifier an organisation sets.' },
    { id: 'export', label: 'Session export', hint: 'The destinations an organisation sends its sessions to (Phoenix, an OpenTelemetry Collector).' },
    { id: 'upstream_token', label: 'Upstream token endpoints', hint: 'Token endpoints a minting provider exchanges its stored credential at.' },
    { id: 'web', label: 'Web fetch', hint: 'URLs the built-in web tool fetches — chosen by end users and models.' },
    { id: 'cimd', label: 'Client metadata documents', hint: 'OAuth client metadata URLs a client advertises — reachable without signing in.' },
  ];

  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);
  const draft = useDraft(Object.fromEntries(SURFACES.map((s) => [s.id, ''])) as Record<Surface, string>);

  function toText(e: Egress): Record<Surface, string> {
    const out = {} as Record<Surface, string>;
    for (const s of SURFACES) out[s.id] = e[s.id].join('\n');
    return out;
  }

  function toList(text: string): string[] {
    return text
      .split(/[\n,]/)
      .map((v) => v.trim())
      .filter((v) => v !== '');
  }

  async function load() {
    loading = true;
    const { data, error } = await adminApi.GET('/api/v1/admin/global/egress');
    loadError = error ? extractError(error) : '';
    if (data) draft.seed(toText(data));
    loading = false;
  }

  onMount(load);

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const body: components['schemas']['UpdateEgressSettings'] = {};
    for (const id of Object.keys(draft.changes()) as Surface[]) body[id] = toList(sent[id]);
    const { data, error } = await adminApi.PATCH('/api/v1/admin/global/egress', { body });
    if (error) {
      toast.error('Failed to save the egress lists', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
    } else if (data) {
      draft.savedChanges(sent, toText(data));
      toast.success('Egress lists saved — gateways apply them within seconds, no restart.');
    }
    saving = false;
  }
</script>

<div class="space-y-6">
  <div class="p-4 rounded-lg bg-(--info-bg) border border-(--info-border) text-(--info-text) text-sm">
    <p class="font-semibold mb-1">Internal egress</p>
    <p>
      Which private-network destinations each kind of outbound call may reach. Public addresses are
      always reachable and the cloud metadata endpoint never is. One entry per line:
      <span class="font-mono">*</span> (every private address), an IP address, a CIDR prefix
      (<span class="font-mono">10.0.0.0/8</span>) or a host name (that exact name). An empty list
      reaches no private address. Changes apply to every gateway without a restart.
    </p>
  </div>

  <StoredForm {loading} error={loadError} onretry={load}>
    <div class="grid gap-4 md:grid-cols-2">
      {#each SURFACES as s (s.id)}
        <div class="card p-4">
          <label for={`egress-${s.id}`} class="block text-sm font-semibold text-(--text-primary)">{s.label}</label>
          <p class="text-xs text-(--text-secondary) mt-0.5 mb-2">{s.hint}</p>
          <textarea
            id={`egress-${s.id}`}
            data-surface={s.id}
            bind:value={draft.value[s.id]}
            rows="4"
            spellcheck="false"
            placeholder="No private address"
            class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-xs font-mono focus:outline-hidden focus:border-(--accent) transition-colors resize-y"
          ></textarea>
        </div>
      {/each}
    </div>

    {#if draft.dirty}
      <SaveBar {saving} data-testid="settings-save-bar" ondiscard={() => draft.discard()} onsave={save} />
    {/if}
  </StoredForm>
</div>
