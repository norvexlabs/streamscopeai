<script lang="ts">
  // Draws the question of `ask()` (`#lib/ask.svelte.ts`). Mounted once, in the
  // root layout. A question left open by a page that goes away is answered "no"; one asked
  // on a tab stays, whose name may reach the address after the question.
  import { afterNavigate } from '$app/navigation';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import { asker } from '#lib/ask.svelte.js';

  afterNavigate(({ from, to }) => {
    if (from?.url.pathname !== to?.url.pathname) asker.settle(false);
  });
  const q = $derived(asker.question);
</script>

<ConfirmDialog
  open={q !== null}
  title={q?.title}
  message={q?.message ?? ''}
  confirmLabel={q?.confirmLabel}
  destructive={q?.destructive}
  requireText={q?.requireText}
  onconfirm={() => asker.settle(true)}
  oncancel={() => asker.settle(false)}
/>
