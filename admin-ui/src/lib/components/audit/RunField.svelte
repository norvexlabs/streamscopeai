<script lang="ts">
  // The Run line of a request's detail: the sandbox it was sent from, linking
  // to its run on the Runs tab. Nothing where the gateway asked nothing.
  import { page } from '$app/state';
  import type { AuditLogRow } from '#lib/api-types.js';
  import { runsHref } from '#lib/deeplinks.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { portalWorkspace } from '#lib/selfScoped.js';
  import { runOrigin, runLinkWindow } from '#lib/runOrigin.js';
  import { scopeHref } from '#lib/tenant.js';
  import Icon from '#lib/components/Icon.svelte';
  import DetailField from '#lib/components/audit/DetailField.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type RunOf = Pick<AuditLogRow, 'run_id' | 'attestation' | 'timestamp' | 'user_id'>;

  let { row }: { row: RunOf } = $props();

  const origin = $derived(runOrigin(row.attestation));
  // The portal's Runs tab is there only while both its pages are.
  const reachable = $derived(!pageHidden('sessions', page.data) && !pageHidden('requests', page.data));
  const viewedWorkspace = portalWorkspace();
  const portal = $derived(page.url.pathname.startsWith('/portal/'));
  const href = $derived(
    row.run_id && reachable
      ? scopeHref(
          page.params.slug ?? '',
          page.url.pathname,
          runsHref({
            run_id: row.run_id,
            ...runLinkWindow(row.timestamp),
            ...(portal ? { workspace_id: viewedWorkspace() } : { user_id: row.user_id }),
          }),
        )
      : undefined,
  );
</script>

{#snippet body()}
  {#if row.attestation?.kind === 'sandbox'}<Icon name="sandbox" size="sm" color="currentColor" />{/if}{origin}
{/snippet}

{#if origin}
  <DetailField label={m.audit_detail_run()}>
    {#if href}
      <a {href} class="inline-flex items-center gap-1 text-(--accent) hover:underline" title={m.audit_run_id({ id: row.run_id ?? '' })} onclick={(e) => e.stopPropagation()}>{@render body()}</a>
    {:else}
      <span class="inline-flex items-center gap-1 text-(--text-primary)" title={row.run_id ? m.audit_run_id({ id: row.run_id }) : undefined}>{@render body()}</span>
    {/if}
  </DetailField>
{/if}
