<script lang="ts">
  // On a Layered profile, whether the state of an item is the Default's or its own.
  import { m } from '#lib/paraglide/messages.js';
  import { originOf, type ProfileSwitch, type SwitchOrigin } from '#lib/profileSwitches.js';
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';

  let { entry }: { entry: ProfileSwitch } = $props();

  const LOOK: Record<SwitchOrigin, { color: TagColor; text: () => string; hint: () => string }> = {
    default: { color: 'teal', text: m.switch_from_default, hint: m.switch_from_default_hint },
    changed: { color: 'amber', text: m.switch_changed, hint: m.switch_changed_hint },
    same: { color: 'neutral', text: m.switch_same, hint: m.switch_same_hint },
  };
  const origin = $derived(originOf(entry));
</script>

{#if origin}<TagBadge color={LOOK[origin].color} title={LOOK[origin].hint()}>{LOOK[origin].text()}</TagBadge>{/if}
