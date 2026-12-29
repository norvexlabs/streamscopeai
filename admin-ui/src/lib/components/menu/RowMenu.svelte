<script module lang="ts">
  export interface RowAction {
    label: string;
    run: () => void;
    /** It deletes, revokes or wipes: last, after a line, in red. */
    danger?: boolean;
    disabled?: boolean;
  }
</script>

<script lang="ts">
  // What can be done with a row besides opening it. The action a person comes for
  // stays a link on the row; a switch stays a switch.
  import { DropdownMenu } from 'bits-ui';
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    /** The row's name: several menus stand on one page. */
    name: string;
    /** `null` for one that this row has not. */
    actions: readonly (RowAction | null | undefined | false)[];
    /** What is under way on the row ("Refreshing…"): the menu closed on the choice. */
    busy?: string;
  }
  let { name, actions, busy }: Props = $props();

  const shown = $derived(actions.filter((a) => !!a));
  const safe = $derived(shown.filter((a) => !a.danger));
  const danger = $derived(shown.filter((a) => a.danger));
  const ITEM = 'flex cursor-pointer items-center rounded-md px-2.5 py-1.5 text-sm outline-none data-highlighted:bg-(--bg-hover) data-disabled:cursor-default data-disabled:opacity-50';
</script>

{#snippet entry(a: RowAction, tone: string)}
  <DropdownMenu.Item class="{ITEM} {tone}" disabled={a.disabled} onSelect={a.run}>{a.label}</DropdownMenu.Item>
{/snippet}

{#if shown.length > 0}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger
      aria-label={m.menu_actions_of({ name })}
      title={busy ?? m.common_actions()}
      aria-busy={!!busy}
      class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-(--text-secondary) hover:bg-(--bg-hover) hover:text-(--text-primary) data-[state=open]:bg-(--bg-hover)">
      {#if busy}
        <span class="h-4 w-4 animate-spin rounded-full border-2 border-(--accent) border-t-transparent"></span>
      {:else}
        <Icon name="moreActions" size="md" color="currentColor" />
      {/if}
    </DropdownMenu.Trigger>
    <DropdownMenu.Portal>
      <DropdownMenu.Content align="end" sideOffset={4} class="z-50 min-w-44 rounded-lg border border-(--border) bg-(--bg-secondary) p-1 shadow-(--shadow-pop)">
        {#each safe as a (a.label)}{@render entry(a, 'text-(--text-primary)')}{/each}
        {#if safe.length && danger.length}<DropdownMenu.Separator class="my-1 h-px bg-(--border)" />{/if}
        {#each danger as a (a.label)}{@render entry(a, 'text-(--error-text)')}{/each}
      </DropdownMenu.Content>
    </DropdownMenu.Portal>
  </DropdownMenu.Root>
  <span role="status" class="sr-only">{busy ?? ''}</span>
{/if}
