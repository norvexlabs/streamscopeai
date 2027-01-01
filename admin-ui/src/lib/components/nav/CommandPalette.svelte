<script lang="ts">
  // Ctrl+K: every page, tab and setting the viewer has, and what the organisation
  // made, by a few letters of its name. It opens the place itself: the page, its
  // tab, and the setting marked on it.
  import { Command, Dialog } from 'bits-ui';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import Icon from '#lib/components/Icon.svelte';
  import { profileThings, readThings } from '#lib/consoleThings.js';
  import type { IconName } from '#lib/icons.js';
  import type { NavCluster } from '#lib/nav.js';
  import { pageScore } from '#lib/pageScore.js';
  import { m } from '#lib/paraglide/messages.js';
  import { settingsFor, type Destination } from '#lib/settingsIndex.js';
  import { showSetting } from '#lib/settingSpot.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import { thref, untenant } from '#lib/tenant.js';

  interface Props {
    /** The menu as the viewer has it, its addresses under the tenant. */
    nav: NavCluster[];
    viewer: { isSystemTenant: boolean; isSuperAdmin: boolean };
    collapsed?: boolean;
  }
  let { nav, viewer, collapsed = false }: Props = $props();

  let open = $state(false);
  let search = $state('');
  /** What the organisation named: read each time it opens. */
  let things = $state.raw<Destination[]>([]);

  type Entry = Omit<Destination, 'menu'> & { icon: IconName };

  const clusters = $derived(
    nav.map((c) => ({
      label: c.label,
      items: c.items.flatMap((i) => (i.kind === 'leaf' ? [{ ...i, within: '' }] : i.children.map((x) => ({ ...x, within: i.label })))),
    })),
  );
  /** By tenant-relative address: what the index and the reads name their page with. */
  const menu = $derived(new Map(clusters.flatMap((c) => c.items).map((i) => [untenant(i.href), i])));
  const names = $derived(new Map([...menu].map(([href, i]) => [href, i.label])));

  const slug = $derived(page.params.slug ?? '');
  const placed = (all: Destination[]): Entry[] => all.map((d) => ({ ...d, href: thref(slug, d.href), icon: menu.get(d.menu)?.icon ?? 'cog' }));
  const pages = $derived(clusters.map((c) => ({ label: c.label, items: c.items.map((i): Entry => ({ id: i.href, label: i.label, within: i.within, href: i.href, icon: i.icon })) })));
  // The menu alone until something is typed: the rest is too long to be read.
  const groups = $derived(
    search.trim() === ''
      ? pages
      : [
          ...pages,
          { label: m.common_settings(), items: placed(settingsFor(names, viewer)) },
          { label: m.nav_palette_made(), items: placed([...profileThings(new Set(menu.keys())), ...things]) },
        ],
  );

  async function read() {
    const asked = slug;
    // The layout does not read them on a page that only shows traffic.
    profileLists.loadAll();
    const all = await readThings(new Set(menu.keys()));
    if (asked === slug) things = all;
  }
  function show(next: boolean) {
    open = next;
    search = '';
    if (next) void read();
  }
  async function choose(entry: Entry) {
    show(false);
    await goto(entry.href);
    if (entry.spot) showSetting(entry.spot);
  }
  function onkeydown(e: KeyboardEvent) {
    if (!(e.metaKey || e.ctrlKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== 'k') return;
    e.preventDefault();
    show(!open);
  }
</script>

<svelte:window {onkeydown} />
<button
  type="button"
  onclick={() => show(true)}
  aria-label={m.nav_palette_open()}
  title={m.nav_palette_open()}
  class={['mx-3 mt-3 flex h-8 shrink-0 items-center gap-2 rounded-lg border border-(--border) px-2.5 text-xs text-(--text-tertiary) hover:bg-(--bg-elevated)', collapsed && 'justify-center']}
  data-testid="palette-button">
  <Icon name="search" size="sm" tone="neutral" />
  {#if !collapsed}
    <span>{m.nav_palette_short()}</span>
    <!-- i18n-ok: names of keys -->
    <kbd class="ml-auto rounded-sm border border-(--border) px-1 text-xs">Ctrl K</kbd>
  {/if}
</button>
<Dialog.Root bind:open={() => open, show}>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 z-40 bg-(--bg-scrim)" />
    <!-- The focus goes to what was chosen, not back to the button. -->
    <Dialog.Content onCloseAutoFocus={(e) => e.preventDefault()} class="fixed left-1/2 top-[16vh] z-50 w-full max-w-xl -translate-x-1/2 overflow-hidden rounded-xl border border-(--border) bg-(--bg-card) shadow-(--shadow-pop)">
      <Dialog.Title class="sr-only">{m.nav_palette_open()}</Dialog.Title>
      <Command.Root loop filter={(_, typed, [label = '', within = ''] = []) => pageScore(typed, label, within)}>
        <div class="flex items-center gap-2.5 border-b border-(--border) px-4">
          <Icon name="search" size="sm" tone="neutral" />
          <Command.Input bind:value={search} placeholder={m.nav_palette_open()} aria-label={m.nav_palette_open()} class="h-12! w-full bg-transparent text-sm outline-none!" />
        </div>
        <Command.List class="max-h-90 overflow-y-auto p-1.5">
          <Command.Empty class="py-8 text-center text-sm text-(--text-secondary)">{m.nav_palette_none()}</Command.Empty>
          {#each groups as g (g.label)}
            <Command.Group>
              <Command.GroupHeading class="px-2.5 pb-1 pt-2 text-[11px] font-medium text-(--text-tertiary)">{g.label}</Command.GroupHeading>
              <Command.GroupItems>
                {#each g.items as i (i.id)}
                  <Command.Item value={i.id} keywords={[i.label, i.within]} onSelect={() => void choose(i)} class="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] data-selected:bg-(--nav-active-bg)">
                    <Icon name={i.icon} size="sm" /><span class="truncate">{i.label}</span>{#if i.within}<span class="ml-auto max-w-1/2 shrink-0 truncate pl-3 text-xs text-(--text-tertiary)">{i.within}</span>{/if}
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
