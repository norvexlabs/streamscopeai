<script lang="ts">
  // The end of a row on the page of a profile that picks among the items of a
  // catalog: its switch, stored at once, and the way back to the Default.
  import { m } from '#lib/paraglide/messages.js';
  import type { ProfileSwitches } from '#lib/profileContent.svelte.js';
  import { switched, type ProfileSwitch, type SwitchChange } from '#lib/profileSwitches.js';
  import { toast } from '#lib/toast.svelte.js';
  import Switch from '#lib/components/forms/Switch.svelte';
  import RowMenu, { type RowAction } from '#lib/components/menu/RowMenu.svelte';

  interface Props {
    name: string;
    entry: ProfileSwitch;
    switches: ProfileSwitches;
    /** Why it cannot be switched on; empty when it can. */
    blocked?: string;
    menu?: readonly RowAction[];
  }
  let { name, entry, switches, blocked = '', menu = [] }: Props = $props();

  async function store(change: SwitchChange) {
    const refused = await switches.change(change);
    if (refused) toast.error(m.switch_failed({ name }), { body: refused });
  }
  const follows = $derived(entry.inherited !== null && entry.own !== null);
</script>

<Switch
  size="sm"
  label={m.switch_run_here({ name })}
  checked={entry.runs}
  disabled={!!blocked && !entry.runs}
  title={blocked && !entry.runs ? blocked : undefined}
  save={(next) => store(switched(entry, next))}
/>
<RowMenu {name} actions={[...menu, follows && { label: m.switch_follow(), run: () => void store({ id: entry.id, enabled: null }) }]} />
