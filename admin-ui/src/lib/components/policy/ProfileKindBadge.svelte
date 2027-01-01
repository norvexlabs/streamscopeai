<script lang="ts">
  // What a profile is to the others of its kind: the Default, on top of it, or on its own.
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    isDefault: boolean;
    standalone: boolean;
    /** Every profile of the kind stands alone: only the Default is told apart. */
    standaloneOnly?: boolean;
  }
  let { isDefault, standalone, standaloneOnly = false }: Props = $props();
</script>

{#if isDefault}
  <TagBadge color="indigo">{m.common_default()}</TagBadge>
{:else if !standaloneOnly}
  <TagBadge>{standalone ? m.profile_standalone() : m.profile_layered()}</TagBadge>
{/if}
