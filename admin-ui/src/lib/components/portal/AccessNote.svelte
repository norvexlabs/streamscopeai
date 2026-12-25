<script lang="ts">
  /**
   * Portal — one line where something is limited or missing: what it is, the
   * way to ask for it, and the page that shows the rest.
   */
  import { page } from '$app/state';
  import { pthref } from '#lib/tenant.js';
  import type { AskKind } from '#lib/portalAsk.js';
  import { m } from '#lib/paraglide/messages.js';
  import AskForm from '#lib/components/portal/AskForm.svelte';

  let { text, kind, workspaceId }: {
    text: string;
    kind: AskKind;
    /** Where it is asked for; without one there is nothing to ask in. */
    workspaceId: string | null | undefined;
  } = $props();

  let ask = $state<{ kind: AskKind } | null>(null);
</script>

<p class="text-xs text-(--text-secondary)" data-testid="access-note">
  {text}
  {#if workspaceId}
    <button type="button" onclick={() => (ask = { kind })} class="text-(--accent) hover:underline">{m.portal_my_access_ask()}</button>
    ·
  {/if}
  <a href={pthref(page.params.slug ?? '', '/portal/access')} class="text-(--accent) hover:underline">{m.portal_note_see()}</a>
</p>
{#if workspaceId}
  <AskForm {ask} {workspaceId} onclose={() => (ask = null)} />
{/if}
