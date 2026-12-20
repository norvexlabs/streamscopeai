<script lang="ts">
  // One click for the requests (or sessions) sent from outside the sandbox: the
  // badge filter's `unattested` code, set or cleared in the same value the badge
  // picker edits, so the two always agree.
  import Icon from '#lib/components/Icon.svelte';
  import { parseBadgeFilter, toggleBadgeFilter } from '#lib/badges.js';
  import { m } from '#lib/paraglide/messages.js';

  let { value = $bindable(''), onchange }: { value: string; onchange: () => void } = $props();

  const on = $derived(parseBadgeFilter(value).includes('unattested'));

  function toggle() {
    value = toggleBadgeFilter(value, 'unattested');
    onchange();
  }
</script>

<button
  type="button"
  aria-pressed={on}
  title={m.badge_help_unattested()}
  onclick={toggle}
  class="inline-flex h-(--control-h) items-center gap-1.5 rounded-lg border px-3 text-sm transition-colors {on
    ? 'border-(--warning) bg-(--warning-bg) text-(--warning-text)'
    : 'border-(--border) text-(--text-secondary) hover:text-(--text-primary)'}"
>
  <Icon name="sandboxOff" size="sm" color="currentColor" />
  {m.audit_run_outside()}
</button>
