<script lang="ts">
  // Brings the supplied items of a catalog back as the release ships them.
  import { adminApi } from '#lib/api-client.js';
  import { extractError, restoredText } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import type { CatalogKind } from '#lib/profileContent.svelte.js';
  import { toast } from '#lib/toast.svelte.js';

  let { kind, onrestored }: { kind: CatalogKind; onrestored: () => Promise<void> } = $props();
  let busy = $state(false);

  async function restore() {
    const message = kind === 'expert' ? m.switch_restore_experts() : m.switch_restore_programs();
    if (!(await ask({ title: m.switch_restore(), message, confirmLabel: m.switch_restore(), destructive: true }))) return;
    busy = true;
    const { data, error } = kind === 'expert'
      ? await adminApi.POST('/api/v1/admin/experts/actions/restore-supplied', {})
      : await adminApi.POST('/api/v1/admin/transforms/programs/actions/restore-supplied', {});
    busy = false;
    if (error) {
      toast.error(m.switch_restore_failed(), { body: extractError(error) });
      return;
    }
    toast.success(restoredText(data) ?? m.switch_restored());
    await onrestored();
  }
</script>

<button type="button" onclick={() => void restore()} disabled={busy} class="btn-secondary shrink-0">{m.switch_restore()}</button>
