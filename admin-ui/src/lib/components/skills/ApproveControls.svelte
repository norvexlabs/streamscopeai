<!--
  Approve one skill or one local MCP server in a Skills & local MCP profile:
  the profile, how its developers get it, and the button.
-->
<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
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

  // The Default until another is picked: the list can arrive after this is shown.
  let picked = $state<string | null>(null);
  const profileId = $derived(picked ?? profileLists.skillsMcp.find((p) => p.is_default)?.id ?? '');
  const profile = $derived(profileLists.skillsMcp.find((p) => p.id === profileId));
  // What the chosen profile does with it now, until the administrator says
  // otherwise.
  let chosen = $state<{ profile: string; how: How } | null>(null);
  const how = $derived<How>(chosen?.profile === profileId ? chosen.how : installedIn.includes(profileId) ? 'installed' : 'available');
</script>

{#if profileLists.error('skills_mcp')}
  <div class="mb-3"><ReadFailure title={m.skills_profiles_unread()} error={profileLists.error('skills_mcp')} onretry={() => void profileLists.load('skills_mcp')} /></div>
{/if}
<div class="flex items-end gap-3 flex-wrap">
  <FormField label={m.common_profile()} for="approve-profile">
    <SelectInput id="approve-profile" bind:value={() => profileId, (next) => (picked = next)} fluid={false}>
      {#each profileLists.skillsMcp as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
    </SelectInput>
  </FormField>
  <FormField label={m.skills_approve_for()} for="approve-how">
    <SelectInput id="approve-how" bind:value={() => how, (next) => (chosen = { profile: profileId, how: next })} fluid={false} disabled={availableOnly}>
      <option value="available">{m.skills_approve_available()}</option>
      <option value="installed">{m.skills_installed()}</option>
    </SelectInput>
  </FormField>
  {#if approvedIn.includes(profileId)}<StatusChip label={approvedLabel} icon="checkCircle" tone="success" />{/if}
  <button type="button" onclick={() => profile && onapprove(profile, how === 'installed')} disabled={disabled || !profile || approving} class="btn-primary">
    {approving ? m.skills_approving() : m.portal_consent_approve()}
  </button>
</div>
