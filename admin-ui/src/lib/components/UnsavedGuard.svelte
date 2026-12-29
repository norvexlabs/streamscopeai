<script lang="ts">
  // Asks before a navigation drops the unsaved edits of a `useDraft` form.
  // Mounted once, in the root layout; `<Tabs>` asks the same question.
  import { beforeNavigate, goto } from '$app/navigation';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import { hasUnsaved } from '#lib/draft.svelte.js';
  import { leaveGuard } from '#lib/leaveGuard.svelte.js';
  import { m } from '#lib/paraglide/messages.js';

  beforeNavigate((nav) => {
    if (!hasUnsaved()) return;
    // On a closing or reloading page, cancelling makes the browser ask.
    nav.cancel();
    const target = nav.to?.url;
    if (nav.type === 'leave' || !target) return;
    void leaveGuard.ask().then((leave) => {
      if (!leave) return;
      // `goto` takes only a route of this app.
      if (nav.willUnload) window.location.href = target.href;
      else void goto(target);
    });
  });
</script>

<ConfirmDialog
  open={leaveGuard.asking}
  title={m.common_discard_title()}
  message={m.common_discard_body()}
  confirmLabel={m.common_discard()}
  cancelLabel={m.common_keep_editing()}
  destructive
  onconfirm={() => leaveGuard.settle(true)}
  oncancel={() => leaveGuard.settle(false)}
/>
