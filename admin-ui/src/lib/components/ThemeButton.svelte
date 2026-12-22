<script lang="ts">
  // The colour theme: each press goes to the next of dark, light and the
  // device's own. Applied at once and kept in a cookie, so the next page
  // arrives in it.
  import Icon from '#lib/components/Icon.svelte';
  import { nextTheme, themeCookie, type Theme } from '#lib/theme.js';

  let {
    theme,
    describe,
  }: {
    theme: Theme;
    /** The button in words, in the page's language: the theme now, and the one a press gives. */
    describe: (now: Theme, next: Theme) => string;
  } = $props();

  let picked = $state<Theme | null>(null);
  const current = $derived(picked ?? theme);
  const said = $derived(describe(current, nextTheme(current)));
  const ICONS = { dark: 'moon', light: 'sun', system: 'desktop' } as const;

  function onclick() {
    picked = nextTheme(current);
    const page = document.documentElement;
    // The page changes as one: a control that fades its colours would lag behind.
    page.dataset.themeChanging = '';
    page.dataset.theme = picked;
    void page.offsetWidth;
    delete page.dataset.themeChanging;
    document.cookie = themeCookie(picked, location.protocol === 'https:');
  }
</script>

<button
  type="button"
  class="shrink-0 p-1.5 rounded-md text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
  title={said}
  aria-label={said}
  {onclick}
  data-theme-button={current}
>
  <Icon name={ICONS[current]} size="sm" color="currentColor" />
</button>
