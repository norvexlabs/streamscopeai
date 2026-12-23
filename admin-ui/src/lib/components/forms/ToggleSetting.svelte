<script lang="ts">
  /**
   * A labelled yes/no. With `save` it is a switch, stored at once; without, it is
   * a checkbox, one value of a form, stored by the form's own Save. The look tells
   * the user which of the two it is, so a caller never chooses it.
   */
  import type { Snippet } from 'svelte';
  import Switch from './Switch.svelte';

  interface Base {
    label: string;
    /** Optional inline element rendered right after the label (e.g. a badge). */
    labelSuffix?: Snippet;
    description?: string;
    value: boolean;
    /** Shown under the description while it is on: what a risky choice implies. */
    warningWhenOn?: string;
    disabled?: boolean;
  }
  /** Part of a form: `bind:value`, stored by the form's Save. */
  type InForm = Base & { save?: never; onValueChange?: (value: boolean) => void };
  /** Stored at once. `save` reports its own failure and answers whether the new
   *  value was stored; until it does the switch is locked, and a refused one goes back. */
  type AtOnce = Base & { save: (next: boolean) => Promise<boolean>; onValueChange?: never };
  type Props = InForm | AtOnce;

  let {
    label,
    labelSuffix,
    description,
    value = $bindable(),
    warningWhenOn,
    disabled = false,
    onValueChange,
    save,
  }: Props = $props();

  const uid = $props.id();

  async function store(next: boolean) {
    if (await save?.(next)) value = next;
  }
</script>

{#snippet about()}
  {#if description}
    <p id="{uid}-about" class="text-xs text-(--text-secondary) mt-0.5">{description}</p>
  {/if}
  {#if value && warningWhenOn}
    <p class="text-xs text-(--warning) mt-1">{warningWhenOn}</p>
  {/if}
{/snippet}

{#if save}
  <div class="flex items-start justify-between gap-4">
    <div class="min-w-0">
      <p id="{uid}-label" class="font-medium text-(--text-primary) flex items-center gap-1.5 min-w-0">
        <span class="truncate">{label}</span>
        {#if labelSuffix}{@render labelSuffix()}{/if}
      </p>
      {@render about()}
    </div>
    <Switch checked={value} save={store} {disabled} aria-labelledby="{uid}-label" />
  </div>
{:else}
  <div class="flex items-start gap-2.5">
    <input
      id="{uid}-box"
      type="checkbox"
      bind:checked={() => value, (next) => { value = next; onValueChange?.(next); }}
      {disabled}
      aria-describedby={description ? `${uid}-about` : undefined}
      class="mt-1 w-4 h-4 shrink-0 accent-(--accent) disabled:opacity-50"
    />
    <div class="min-w-0">
      <div class="flex items-center gap-1.5 min-w-0">
        <label for="{uid}-box" class="font-medium text-(--text-primary)">{label}</label>
        {#if labelSuffix}{@render labelSuffix()}{/if}
      </div>
      {@render about()}
    </div>
  </div>
{/if}
