<script lang="ts">
  // Every page the viewer may open, by a few letters of its name.
  import { Command, Dialog } from 'bits-ui';
  import { goto } from '$app/navigation';
  import Icon from '#lib/components/Icon.svelte';
  import type { IconName } from '#lib/icons.js';
  import type { NavCluster } from '#lib/nav.js';
  import { pageScore } from '#lib/pageScore.js';
  import { m } from '#lib/paraglide/messages.js';

  let { nav, collapsed = false }: { nav: NavCluster[]; collapsed?: boolean } = $props();
  let open = $state(false);
  type Entry = { href: string; label: string; icon: IconName; within?: string };
  const groups = $derived(
    nav.map((c) => ({
      label: c.label,
      items: c.items.flatMap((i): Entry[] => (i.kind === 'leaf' ? [i] : i.children.map((x) => ({ ...x, within: i.label })))),
    })),
  );
  function onkeydown(e: KeyboardEvent) {
    if (!(e.metaKey || e.ctrlKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== 'k') return;
    e.preventDefault();
    open = !open;
  }
</script>

<svelte:window {onkeydown} />
<button
  type="button"
  onclick={() => (open = true)}
  aria-label={m.nav_palette_open()}
  title={m.nav_palette_open()}
  class={['mx-3 mt-3 flex h-8 shrink-0 items-center gap-2 rounded-lg border border-(--border) px-2.5 text-xs text-(--text-tertiary) hover:bg-(--bg-elevated)', collapsed && 'justify-center']}
  data-testid="palette-button">
  <Icon name="search" size="sm" tone="neutral" />
  {#if !collapsed}
    <span>{m.nav_palette_short()}</span>
    <!-- i18n-ok: names of keys -->
    <kbd class="ml-auto rounded-sm border border-(--border) px-1 text-[10px]">Ctrl K</kbd>
  {/if}
</button>
<Dialog.Root bind:open>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 z-40 bg-(--bg-scrim)" />
    <Dialog.Content class="fixed left-1/2 top-[16vh] z-50 w-full max-w-xl -translate-x-1/2 overflow-hidden rounded-xl border border-(--border) bg-(--bg-card) shadow-(--shadow-pop)">
      <Dialog.Title class="sr-only">{m.nav_palette_open()}</Dialog.Title>
      <Command.Root loop filter={(_, search, names) => pageScore(search, names ?? [])}>
        <div class="flex items-center gap-2.5 border-b border-(--border) px-4">
          <Icon name="search" size="sm" tone="neutral" />
          <Command.Input placeholder={m.nav_palette_open()} aria-label={m.nav_palette_open()} class="h-12! w-full bg-transparent text-sm outline-none!" />
        </div>
        <Command.List class="max-h-90 overflow-y-auto p-1.5">
          <Command.Empty class="py-8 text-center text-sm text-(--text-secondary)">{m.nav_palette_none()}</Command.Empty>
          {#each groups as g (g.label)}
            <Command.Group>
              <Command.GroupHeading class="px-2.5 pb-1 pt-2 text-[11px] font-medium text-(--text-tertiary)">{g.label}</Command.GroupHeading>
              <Command.GroupItems>
                {#each g.items as i (i.href)}
                  <Command.Item value={i.href} keywords={[i.label, i.within ?? '']} onSelect={() => { open = false; void goto(i.href); }} class="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] data-selected:bg-(--nav-active-bg)">
                    <Icon name={i.icon} size="sm" />{i.label}{#if i.within}<span class="text-xs text-(--text-tertiary)">{i.within}</span>{/if}
                  </Command.Item>
                {/each}
              </Command.GroupItems>
            </Command.Group>
          {/each}
        </Command.List>
      </Command.Root>
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
