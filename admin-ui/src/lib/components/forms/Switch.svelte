<script lang="ts">
  // A switch that stores its new state at once: the control alone, for a row
  // that already shows its name. `<ToggleSetting save>` is this one with a label.
  import type { HTMLButtonAttributes } from 'svelte/elements';

  interface Props extends Pick<HTMLButtonAttributes, 'title' | 'aria-labelledby'> {
    checked: boolean;
    /** What it turns on, for a screen reader; not whether it is on. */
    label?: string;
    /** Stores `next`, and reports its own failure. The switch is locked until it
     *  ends, then shows `checked` again: a refused change goes back. */
    save: (next: boolean) => Promise<unknown>;
    disabled?: boolean;
    /** `sm` in a table row or a list. */
    size?: 'sm' | 'md';
    'data-testid'?: string;
  }
  let { checked, label, save, disabled = false, size = 'md', ...rest }: Props = $props();

  // What was asked for, while `save` runs.
  let asked = $state<boolean | null>(null);
  const shown = $derived(asked ?? checked);

  const SIZE = {
    sm: { track: 'w-8 h-4', knob: 'w-3 h-3', on: 'translate-x-4' },
    md: { track: 'w-11 h-6', knob: 'w-5 h-5', on: 'translate-x-5' },
  };
  const s = $derived(SIZE[size]);

  async function flip(e: MouseEvent) {
    // The row it sits in may open on a click.
    e.stopPropagation();
    if (asked !== null) return;
    asked = !checked;
    try {
      await save(asked);
    } finally {
      asked = null;
    }
  }
</script>

<button
  type="button"
  role="switch"
  aria-checked={shown}
  aria-label={label}
  onclick={flip}
  disabled={disabled || asked !== null}
  class="relative inline-block align-middle rounded-full transition-colors shrink-0 disabled:opacity-50 disabled:cursor-not-allowed {s.track} {shown ? 'bg-(--accent)' : 'bg-(--toggle-off)'}"
  {...rest}
>
  <span class="absolute top-0.5 left-0.5 bg-(--toggle-knob) ring-1 ring-(--bg-primary)/60 rounded-full shadow-(--shadow-card) transition-transform {s.knob} {shown ? s.on : 'translate-x-0'}"></span>
</button>
