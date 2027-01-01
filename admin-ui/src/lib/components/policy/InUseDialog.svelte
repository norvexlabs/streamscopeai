<script lang="ts">
  // An item of a catalog that a profile runs is not deleted: where to switch it off.
  import { page } from '$app/state';
  import { m } from '#lib/paraglide/messages.js';
  import type { CatalogKind } from '#lib/profileContent.svelte.js';
  import { PROFILE_KINDS } from '#lib/profileKinds.js';
  import { thref } from '#lib/tenant.js';
  import Modal from '#lib/components/Modal.svelte';

  interface Props {
    kind: CatalogKind;
    /** `null` while the dialog is closed. */
    item: { name: string; used_by: readonly { id: string; name: string }[] } | null;
    onclose: () => void;
  }
  let { kind, item, onclose }: Props = $props();
</script>

<Modal open={item !== null} title={m.switch_in_use_title()} maxWidth="max-w-md" {onclose}>
  {#if item}
    <p class="text-sm text-(--text-primary)">{m.switch_in_use({ name: item.name })}</p>
    <ul class="mt-3 space-y-1 text-sm">
      {#each item.used_by as use (use.id)}
        <li><a href={thref(page.params.slug ?? '', `${PROFILE_KINDS[kind].root}/profiles/${use.id}`)} class="text-(--accent) hover:underline">{use.name}</a></li>
      {/each}
    </ul>
  {/if}
</Modal>
