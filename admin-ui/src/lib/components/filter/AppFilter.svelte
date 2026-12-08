<script lang="ts">
  // The App filter: typed text the API matches, case ignored, as a piece of
  // the app's id or of its name in the registry ("code rev" finds Open Code
  // Review). The registry's apps are offered while typing, by name; a pick
  // writes the name and applies it. A dashboard's link uses the exact `app`.
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import TextInput, { type Suggestion } from '#lib/components/forms/TextInput.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    /** The typed text; `''` for every app. */
    value: string;
    /** app_id → display name. */
    apps: Map<string, { name?: string }>;
    label?: string;
    /** Apply the filter: on `change` alone — Enter or leaving the field after
     *  typing, or a pick — so each applies once, with the final text. */
    onapply: () => void;
  }

  let { value = $bindable(''), apps, label = m.browse_filter_app(), onapply }: Props = $props();

  // One suggestion per name, case ignored: two apps may share one (a custom
  // app named as a seeded one), and the list is keyed by value. A shared name
  // shows neither id — the name finds both.
  const suggestions = $derived.by<Suggestion[]>(() => {
    const byName = new Map<string, Suggestion>();
    for (const [id, a] of apps) {
      const value = a.name || id;
      const key = value.toLowerCase();
      const seen = byName.get(key);
      if (seen) seen.label = undefined;
      else byName.set(key, { value, label: a.name && a.name !== id ? id : undefined });
    }
    return [...byName.values()].sort((a, b) => a.value.localeCompare(b.value, undefined, { sensitivity: 'base' }));
  });
</script>

<FilterField {label} class="min-w-32.5">
  <TextInput
    bind:value
    {suggestions}
    data-testid="app-filter"
    placeholder={m.browse_filter_app_placeholder()}
    onchange={onapply}
  />
</FilterField>
