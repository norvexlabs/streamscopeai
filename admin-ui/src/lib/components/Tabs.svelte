<script lang="ts">
  import { leaveGuard } from '#lib/leaveGuard.svelte.js';
  import { setTabParam } from '#lib/tabs.js';
  import type { Snippet } from 'svelte';

  interface Tab {
    id: string;
    label: string;
  }

  let { tabs, active, onchange, label, panel, class: extraClass = '', badge }: {
    tabs: Tab[];
    active: string;
    /** What the tabs are of, for a screen reader. */
    label?: string;
    /** The id of the element that shows the open tab. */
    panel?: string;
    onchange: (tab: string) => void;
    class?: string;
    badge?: Snippet<[string]>;
  } = $props();

  // A tab is not a navigation, so the page's leave guard is asked here.
  async function switchTab(tab: string) {
    if (tab !== active && !(await leaveGuard.ask())) return;
    onchange(tab);
    setTabParam(tab);
  }

  /** The arrows move between the tabs, Enter opens the one reached: opening can ask
   *  about unsaved values, which a passing arrow must not. */
  function onkeydown(e: KeyboardEvent & { currentTarget: HTMLElement }) {
    const all = [...e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]')];
    const now = all.indexOf(document.activeElement as HTMLElement);
    const to = { ArrowRight: now + 1, ArrowLeft: now - 1, Home: 0, End: all.length - 1 }[e.key];
    if (to === undefined || now < 0) return;
    e.preventDefault();
    all.at(to % all.length)?.focus();
  }
</script>

<div role="tablist" tabindex="-1" aria-label={label} {onkeydown} class="flex flex-wrap gap-1 border-b border-(--border) {extraClass}">
  {#each tabs as tab}
    <button
      type="button"
      role="tab"
      aria-selected={active === tab.id}
      aria-controls={active === tab.id ? panel : undefined}
      tabindex={active === tab.id ? 0 : -1}
      onclick={() => switchTab(tab.id)}
      class="px-4 py-2 text-sm font-medium border-b-2 transition-colors {active === tab.id ? 'border-(--accent) text-(--accent)' : 'border-transparent text-(--text-secondary) hover:text-(--text-primary)'}"
    >
      {tab.label}
      {#if badge}
        {@render badge(tab.id)}
      {/if}
    </button>
  {/each}
</div>
