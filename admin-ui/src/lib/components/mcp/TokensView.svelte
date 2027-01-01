<script lang="ts">
  // The access tokens issued to MCP clients, a page at a time.
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { FilterChip } from '#lib/browse/filterChips.js';
  import { auditHref } from '#lib/deeplinks.js';
  import { formatDateTime, formatNumber, formatTimeAgo } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh, UrlFilters, usePagination } from '#lib/hooks.svelte.js';
  import type { IconName, Tone } from '#lib/icons.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onDestroy, onMount } from 'svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];
  type OauthClientRow = components['schemas']['OauthClientRow'];
  type Token = components['schemas']['IssuedTokenRow'];
  type Counts = components['schemas']['TokenStatusBreakdown'];
  type StatusFilter = components['schemas']['TokenStatusFilter'];

  const slug = $derived(page.params.slug ?? '');

  type FilterKey = 'client_id' | 'virtual_server_id' | 'audience' | 'status' | 'q';
  const filters = new UrlFilters<FilterKey>(['client_id', 'virtual_server_id', 'audience', 'status', 'q'], { status: 'active' });
  const pager = usePagination({ limit: 50 });

  let tokens = $state<Token[]>([]);
  let counts = $state<Counts | null>(null);
  let loading = $state(true);
  let failure = $state('');

  const STATUSES: readonly StatusFilter[] = ['active', 'revoked', 'expired', 'all'];
  /** A status typed in the address that is none of these reads as the default. */
  const status = $derived(STATUSES.find((s) => s === filters.values.status) ?? 'active');

  /** How many tokens the list has in all: the counts ignore the status filter. */
  function totalOf(c: Counts, s: StatusFilter): number {
    return s === 'all' ? c.issued : c[s];
  }

  const reads = new LatestRead();
  async function load(): Promise<void> {
    const asked = status;
    const query = {
      limit: pager.limit,
      offset: pager.offset,
      status: asked,
      client_id: filters.values.client_id || undefined,
      virtual_server_id: filters.values.virtual_server_id || undefined,
      audience: filters.values.audience || undefined,
      q: filters.values.q.trim() || undefined,
    };
    const landed = reads.begin(query);
    const { data, error } = await adminApi.GET('/api/v1/admin/mcp/issued-tokens', { params: { query } });
    if (!landed()) return;
    filters.arm();
    loading = false;
    if (error) {
      failure = extractError(error);
      return;
    }
    // The last token of the last page was revoked: show the page before it.
    if (data.items.length === 0 && pager.offset > 0) {
      pager.prev();
      return load();
    }
    failure = '';
    counts = data.total_breakdown;
    tokens = pager.absorbOffset(data);
    pager.total = totalOf(data.total_breakdown, asked);
  }

  // What the two pickers offer. The tokens are read without waiting for them.
  let clients = $state<OauthClientRow[]>([]);
  let endpoints = $state<VirtualServerRow[]>([]);
  let choicesFailure = $state('');
  async function loadChoices() {
    try {
      [clients, endpoints] = await Promise.all([
        fetchAllPages<OauthClientRow>((offset, limit) => adminApi.GET('/api/v1/admin/mcp/oauth-clients', { params: { query: { offset, limit } } })),
        fetchAllPages<VirtualServerRow>((offset, limit) => adminApi.GET('/api/v1/admin/mcp/virtual-servers', { params: { query: { offset, limit } } })),
      ]);
      choicesFailure = '';
    } catch (e: unknown) {
      choicesFailure = extractError(e);
    }
  }

  onMount(() => {
    void load();
    void loadChoices();
  });
  onRefresh(load);

  function apply() {
    clearTimeout(typing);
    pager.offset = 0;
    void load();
  }

  // A read for each pause in the typing, not for each key.
  let typing: ReturnType<typeof setTimeout> | undefined;
  function typed() {
    clearTimeout(typing);
    typing = setTimeout(apply, 200);
  }
  onDestroy(() => clearTimeout(typing));

  const chips = $derived.by(() => {
    const { client_id, virtual_server_id, audience } = filters.values;
    const out: FilterChip[] = [];
    if (client_id) out.push({ keys: ['client_id'], label: m.activity_col_client(), text: clients.find((c) => c.client_id === client_id)?.name ?? client_id });
    if (virtual_server_id) out.push({ keys: ['virtual_server_id'], label: m.mcp_endpoint(), text: endpoints.find((v) => v.id === virtual_server_id)?.slug ?? virtual_server_id });
    if (audience) out.push({ keys: ['audience'], label: m.mcp_tokens_audience_label(), text: audience });
    return out;
  });

  function dropFilter(chip: FilterChip) {
    for (const key of chip.keys) filters.values[key] = '';
    apply();
  }
  function clearFilters() {
    filters.clear();
    apply();
  }

  const shortId = (t: Token) => `${t.jti.slice(0, 8)}…`;

  function stateOf(t: Token): { label: string; icon: IconName; tone: Tone; status: string } {
    if (t.revoked_at) return { label: m.mcp_token_revoked(), icon: 'blocked', tone: 'error', status: 'revoked' };
    const left = new Date(t.expires_at).getTime() - Date.now();
    if (left <= 0) return { label: m.mcp_token_expired(), icon: 'clock', tone: 'neutral', status: 'expired' };
    const hours = left / 3_600_000;
    const label =
      hours >= 24 ? m.mcp_token_days_left({ count: Math.round(hours / 24) })
      : hours >= 1 ? m.mcp_token_hours_left({ count: Math.round(hours) })
      : m.mcp_token_minutes_left({ count: Math.round(left / 60_000) });
    return { label, icon: 'checkCircle', tone: 'success', status: 'active' };
  }

  async function revoke(t: Token) {
    if (!(await ask({
      title: m.mcp_token_revoke_title(),
      message: m.mcp_token_revoke_body({ id: shortId(t) }),
      confirmLabel: m.common_revoke(),
      destructive: true,
    }))) return;
    const { error } = await adminApi.POST('/api/v1/admin/mcp/issued-tokens/{jti}/actions/revoke', { params: { path: { jti: t.jti } } });
    if (error) {
      toast.error(m.mcp_token_revoke_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.mcp_token_revoke_done());
    await load();
  }
</script>

<div class="space-y-4">
  {#if counts}
    <p class="text-sm text-(--text-secondary)" data-testid="token-counts">
      <RichText text={m.mcp_tokens_issued({ count: formatNumber(counts.issued) })} /> ·
      <RichText text={m.mcp_tokens_live({ count: formatNumber(counts.active) })} /> ·
      <RichText text={m.mcp_tokens_ended({ count: formatNumber(counts.revoked + counts.expired) })} />
    </p>
  {/if}

  <FilterBar active={chips} onremove={dropFilter} onclear={clearFilters} dirty={filters.values.q !== '' || status !== 'active'}>
    <FilterField label={m.mcp_tokens_filter()} class="min-w-50 flex-1">
      <TextInput bind:value={filters.values.q} placeholder={m.mcp_tokens_filter_placeholder()} aria-label={m.mcp_tokens_filter()} oninput={typed} />
    </FilterField>
    <FilterField label={m.activity_col_client()} class="min-w-40">
      <SelectInput bind:value={filters.values.client_id} onchange={apply}>
        <option value="">{m.mcp_tokens_all_clients()}</option>
        {#each clients as c (c.id)}<option value={c.client_id}>{c.name}</option>{/each}
      </SelectInput>
    </FilterField>
    <FilterField label={m.mcp_endpoint()} class="min-w-40">
      <SelectInput bind:value={filters.values.virtual_server_id} onchange={apply}>
        <option value="">{m.mcp_tokens_all_endpoints()}</option>
        {#each endpoints as v (v.id)}<option value={v.id}>{v.slug}</option>{/each}
      </SelectInput>
    </FilterField>
    <FilterField label={m.common_status()} class="min-w-30">
      <SelectInput bind:value={filters.values.status} onchange={apply}>
        <option value="active">{m.mcp_tokens_status_active()}</option>
        <option value="revoked">{m.mcp_tokens_status_revoked()}</option>
        <option value="expired">{m.mcp_tokens_status_expired()}</option>
        <option value="all">{m.common_all()}</option>
      </SelectInput>
    </FilterField>
  </FilterBar>
  {#if choicesFailure}
    <FormError severity="warning">
      {m.mcp_tokens_choices_failed({ reason: choicesFailure })}
      <button type="button" class="font-medium underline" onclick={() => void loadChoices()}>{m.common_retry()}</button>
    </FormError>
  {/if}

  <ListCard
    {loading}
    error={failure}
    errorTitle={m.mcp_tokens_load_failed()}
    onretry={() => void load()}
    empty={tokens.length === 0}
    emptyTitle={m.mcp_tokens_none()}
    label={m.mcp_tab_tokens()}
  >
    {#each tokens as t (t.jti)}
      <ListRow testid="token-row" name={t.client_name ?? t.client_id} code={shortId(t)} codeTitle={t.jti}>
        {#snippet badges()}<StatusChip {...stateOf(t)} title={formatDateTime(t.revoked_at ?? t.expires_at)} />{/snippet}
        {#snippet about()}
          <p class="mt-0.5 text-xs text-(--text-secondary)">
            {t.user_email} · <code class="font-mono">{t.virtual_server_slug ?? t.virtual_server_id.slice(0, 8)}</code>
            {#if t.scope}· {m.mcp_token_scope()} <code class="font-mono wrap-break-word">{t.scope}</code>{/if}
          </p>
        {/snippet}
        {#snippet figures()}<span title={formatDateTime(t.issued_at)}>{m.mcp_token_issued()} {formatTimeAgo(t.issued_at)}</span>{/snippet}
        {#snippet actions()}
          <a href={thref(slug, auditHref({ kind: 'mcp', jti: t.jti }))} class="text-xs text-(--accent) hover:underline">{m.browse_audit_title()}</a>
          <RowMenu name={shortId(t)} actions={[!t.revoked_at && { label: m.common_revoke(), run: () => void revoke(t), danger: true }]} />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
  {#if !failure}<Pagination state={pager} onchange={load} itemsShown={tokens.length} />{/if}
</div>
