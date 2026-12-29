<script lang="ts">
  // Models × endpoints: which replica serves which model, as discovery found
  // it. The one screen that makes the model-list fusion visible.
  import type { components } from '#lib/generated/api-types.js';
  import { m } from '#lib/paraglide/messages.js';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { cellGlyph, type CellGlyph } from '#lib/endpoints.js';
  import { formatTimeAgo, formatTokens } from '#lib/formatters.js';

  type Membership = components['schemas']['ServerMembershipResponse'];
  type Cell = components['schemas']['MembershipCell'];

  let { membership }: { membership: Membership } = $props();

  const GLYPH: Record<CellGlyph, { mark: string; label: string; classes: string }> = {
    listed: { mark: '●', label: m.llm_matrix_listed(), classes: 'text-(--success-text)' },
    assumed: { mark: '◌', label: m.llm_matrix_assumed(), classes: 'text-(--text-secondary)' },
    not_served: { mark: '—', label: m.llm_matrix_not_served(), classes: 'text-(--text-tertiary)' },
    missing: { mark: '⚠', label: m.llm_matrix_model_missing(), classes: 'text-(--warning-text)' },
  };

  function cellTitle(c: Cell): string {
    const g = GLYPH[cellGlyph(c)];
    const bits = [g.label];
    if (c.context_window) bits.push(m.llm_matrix_window_value({ tokens: formatTokens(c.context_window) }));
    if (c.identity) bits.push(m.llm_matrix_serves({ identity: c.identity }));
    if (c.model_missing_reports) {
      const when = formatTimeAgo(c.model_missing_at);
      bits.push(c.model_missing_reports === 1 ? m.llm_matrix_reports_one({ when }) : m.llm_matrix_reports_other({ count: c.model_missing_reports, when }));
    }
    return bits.join(' · ');
  }

  function servedBy(cells: Cell[]): number {
    return cells.filter((c) => c.state !== 'not_served').length;
  }
</script>

<div class="overflow-x-auto">
  <table class="w-full text-sm" data-testid="membership-matrix">
    <thead>
      <tr class="border-b border-(--border) bg-(--bg-primary)/50">
        <th class="px-4 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_model()}</th>
        <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium whitespace-nowrap">
          {m.llm_matrix_window()}
          <HelpTooltip body={m.llm_matrix_window_help()} />
        </th>
        <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium whitespace-nowrap">{m.llm_matrix_served_by()}</th>
        {#each membership.endpoints as ep, i (ep.id)}
          <th class="px-3 py-2 text-center text-xs text-(--text-secondary) font-medium whitespace-nowrap" title={ep.url}>
            <!-- i18n-ok: the endpoint's short name -->
            <span class="font-mono">ep-{i + 1}</span>
            {#if !ep.enabled}<span class="text-(--text-tertiary)"> {m.llm_matrix_off_suffix()}</span>{/if}
          </th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#each membership.models as row (row.model_id)}
        <tr class="border-b border-(--border)">
          <td class="px-4 py-2">
            <span class="font-mono text-xs text-(--text-primary)">{row.upstream_model}</span>
            {#if row.parent}<span class="text-[10px] text-(--text-secondary) ml-1">{m.llm_matrix_adapter_of({ parent: row.parent })}</span>{/if}
            {#if !row.enabled}<TagBadge color="neutral" class="ml-1">{m.llm_matrix_retired()}</TagBadge>{/if}
            {#if row.window_mismatch}
              <TagBadge color="amber" class="ml-1" title={m.llm_matrix_window_differs_title()}>{m.llm_matrix_window_differs()}</TagBadge>
            {/if}
            {#if row.identity_mismatch}
              <TagBadge color="rose" class="ml-1" title={m.llm_matrix_identity_differs_title()}>{m.llm_matrix_identity_differs()}</TagBadge>
            {/if}
          </td>
          <td class="px-3 py-2 text-right font-mono text-xs text-(--text-secondary)">{row.context_window ? formatTokens(row.context_window) : '—'}</td>
          <td class="px-3 py-2 text-right font-mono text-xs text-(--text-secondary)">{servedBy(row.cells)}/{row.cells.length}</td>
          {#each row.cells as c (c.endpoint_id)}
            {const g = $derived(GLYPH[cellGlyph(c)])}
            <td class="px-3 py-2 text-center {g.classes}" title={cellTitle(c)} data-cell={cellGlyph(c)}>
              <span aria-hidden="true">{g.mark}</span><span class="sr-only">{g.label}</span>
            </td>
          {/each}
        </tr>
      {/each}
    </tbody>
  </table>
  <p class="px-4 py-2 text-[11px] text-(--text-secondary)">
    {m.llm_matrix_legend()}
  </p>
</div>
