import { Draft } from '#lib/draft.svelte.js';
import { useDirtyForm } from '#lib/hooks.svelte.js';
import { untrack } from 'svelte';

/**
 * The values of a form in a dialog: seeded each time it opens on something, and
 * guarded while they differ from that seed. `target` is what is edited; the dialog is
 * closed while it is `null`. A re-read of the page behind it does not seed it again.
 */
export function useModalDraft<K, T extends object>(target: () => K | null, seed: (target: K | null) => T, onopen?: (target: K) => void) {
  const draft = new Draft<T>(seed(null));
  const guard = useDirtyForm();

  // Before the fields render: they bind to what this sets.
  $effect.pre(() => {
    const opened = target();
    if (opened === null) return;
    untrack(() => {
      draft.seed(seed(opened));
      onopen?.(opened);
    });
  });

  $effect(() => {
    if (target() !== null && draft.dirty) guard.markDirty();
    else guard.markClean();
  });

  return { draft, guard };
}
