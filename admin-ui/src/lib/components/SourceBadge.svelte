<!--
  Provenance badge for an inherited/overridden field value: where the resolved
  value comes from. Shared by the capability and pricing editors so the wording
  and colours stay identical.
-->
<script lang="ts" module>
  export type FieldSource = 'user' | 'synced' | 'catalog' | 'default';
</script>

<script lang="ts">
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { source }: { source: FieldSource } = $props();

  const META: Record<FieldSource, { color: TagColor; label: string; title: string }> = {
    user: { color: 'violet', label: m.source_user(), title: m.source_user_hint() },
    synced: { color: 'blue', label: m.source_synced(), title: m.source_synced_hint() },
    catalog: { color: 'teal', label: m.source_catalog(), title: m.source_catalog_hint() },
    default: { color: 'neutral', label: m.common_default(), title: m.source_default_hint() },
  };
</script>

<TagBadge color={META[source].color} title={META[source].title}>{META[source].label}</TagBadge>
