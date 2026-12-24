<!--
  Approve one skill or one local MCP server in a Skills & local MCP profile:
  the profile, how its developers get it, and the button.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { profileLists } from '#lib/scope.svelte.js';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  type How = 'available' | 'installed';

  interface Props {
    /** The profiles that install it for everyone now. */
    installedIn: readonly string[];
    /** The profiles that approve exactly what is shown. */
    approvedIn: readonly string[];
    /** What the chip says for them. */
    approvedLabel: string;
    /** It cannot be installed for everyone. */
    availableOnly?: boolean;
    disabled?: boolean;
    approving: boolean;
    onapprove: (profile: { id: string; name: string }, installed: boolean) => void;
  }
  let { installedIn, approvedIn, approvedLabel, availableOnly = false, disabled = false, approving, onapprove }: Props = $props();

  let profileId = $state(untrack(() => profileLists.skillsMcp.find((p) => p.is_default)?.id ?? ''));
  const profile = $derived(profileLists.skillsMcp.find((p) => p.id === profileId));
  // What the chosen profile does with it now, until the administrator says
  // otherwise.
  let chosen = $state<{ profile: string; how: How } | null>(null);
  const how = $derived<How>(chosen?.profile === profileId ? chosen.how : installedIn.includes(profileId) ? 'installed' : 'available');
</script>

<div class="flex items-end gap-3 flex-wrap">
  <FormField label="Profile" for="approve-profile">
    <SelectInput id="approve-profile" bind:value={profileId} fluid={false}>
      {#each profileLists.skillsMcp as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
    </SelectInput>
  </FormField>
  <FormField label="For its developers" for="approve-how">
    <SelectInput id="approve-how" bind:value={() => how, (next) => (chosen = { profile: profileId, how: next })} fluid={false} disabled={availableOnly}>
      <option value="available">Available: each one adds it</option>
      <option value="installed">Installed for everyone</option>
    </SelectInput>
  </FormField>
  {#if approvedIn.includes(profileId)}<StatusChip label={approvedLabel} icon="checkCircle" tone="success" />{/if}
  <button type="button" onclick={() => profile && onapprove(profile, how === 'installed')} disabled={disabled || !profile || approving} class="btn-primary">
    {approving ? 'Approving…' : 'Approve'}
  </button>
</div>
