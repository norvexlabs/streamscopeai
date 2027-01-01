<script lang="ts">
  // Small read-only marker for rows the gateway manages itself (e.g. the
  // synthetic `builtin-web` MCP upstream). Sibling components disable
  // their Edit / Delete actions on rows that mount this badge so operators
  // never click into a dead-end form.
  import TagBadge from './TagBadge.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    /** Optional title override — default explains the protection. */
    title?: string;
  }
  let { title = m.system_row_hint() }: Props = $props();
</script>

<TagBadge color="indigo" {title}>{m.common_system()}</TagBadge>
