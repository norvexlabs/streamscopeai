<script lang="ts">
  // A skills & local MCP profile's content: a mode for each, and what is
  // approved. Two cards, one save bar.
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { guardUnsaved } from '#lib/draft.svelte.js';
  import { TRUST_MODES, contentUpdate, isSingleFile, sourceLabel } from '#lib/skills.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import { page } from '$app/state';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Content = components['schemas']['SkillsMcpProfile'];
  type Mode = components['schemas']['TrustMode'];
  type Skill = components['schemas']['LibrarySkill'];
  type Server = components['schemas']['McpLocalServer'];

  let { profileId }: { profileId: string } = $props();
  const slug = $derived(page.params.slug ?? '');

  let stored = $state.raw<Content | null>(null);
  let now = $state<Content | null>(null);
  let loadError = $state('');
  let saving = $state(false);
  let addError = $state('');
  // Another administrator, or an approval, changed the profile meanwhile.
  let outdated = $state(false);

  const update = $derived(now && stored ? contentUpdate(now, stored) : {});
  const dirty = $derived(Object.keys(update).length > 0);

  function show(content: Content) {
    stored = content;
    outdated = false;
    now = structuredClone(content);
  }

  let loadGen = 0;
  async function load(id: string) {
    const gen = ++loadGen;
    stored = now = null;
    loadError = '';
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/skills-mcp', { params: { path: { id } } });
    if (gen !== loadGen) return;
    if (error || !data) loadError = extractError(error);
    else show(data);
  }
  $effect(() => void load(profileId));

  guardUnsaved({
    get dirty() {
      return dirty && !saving;
    },
    discard,
  });

  function discard() {
    if (stored) now = structuredClone(stored);
  }

  async function save() {
    const shown = loadGen;
    saving = true;
    const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}/skills-mcp', {
      params: { path: { id: profileId } },
      body: update,
    });
    saving = false;
    if (error || !data) {
      if (extractErrorCode(error) === 'profile_changed' && shown === loadGen) outdated = true;
      else toast.error(m.skills_profile_save_failed(), { body: extractError(error) });
      return;
    }
    // The answer of a profile that was left stands under no other.
    if (shown === loadGen) show(data);
    toast.success(m.skills_profile_saved());
  }

  const modeMeans = (mode: Mode) => TRUST_MODES.find((t) => t.id === mode)?.means ?? '';
  const MODE_OPTIONS = TRUST_MODES.map(({ id, label }) => ({ value: id, label }));

  // ── Add ──
  let foundSkills = new Map<string, Skill>();
  let foundServers = new Map<string, Server>();
  let pickedSkill = $state<PickerItem | null>(null);
  let pickedServer = $state<PickerItem | null>(null);

  async function searchSkills(search: string): Promise<PickerItem[]> {
    const { data, error } = await adminApi.GET('/api/v1/admin/skills', { params: { query: { search: search || undefined, limit: 20 } } });
    if (error) throw new Error(extractError(error));
    foundSkills = new Map(data.items.map((s) => [s.id, s]));
    return data.items.map((s) => ({ id: s.id, label: s.name, sublabel: s.publisher || sourceLabel(s) }));
  }

  async function searchServers(search: string): Promise<PickerItem[]> {
    const { data, error } = await adminApi.GET('/api/v1/admin/local-mcp-servers', { params: { query: { limit: 20, search } } });
    if (error) throw new Error(extractError(error));
    foundServers = new Map(data.items.map((s) => [s.id, s]));
    return data.items
      .map((s) => ({ id: s.id, label: s.name, sublabel: s.slug }));
  }

  function addSkill(item: PickerItem | null) {
    addError = '';
    const skill = item && foundSkills.get(item.id);
    if (!skill || !now) return;
    pickedSkill = null;
    if (now.skills.some((s) => s.name === skill.name)) {
      addError = m.skills_add_same_name({ name: skill.name });
      return;
    }
    // Only what was opened can be approved: its files are here.
    const version = skill.versions.find((v) => v.fetched);
    if (!version) {
      addError = m.skills_add_not_opened({ name: skill.name });
      return;
    }
    now.skills.push({
      skill_id: skill.id, version_id: version.id, name: skill.name, description: skill.description,
      source: skill.source, hash: version.hash, installed: false, newer: false,
    });
  }

  function addServer(item: PickerItem | null) {
    const server = item && foundServers.get(item.id);
    if (!server || !now) return;
    pickedServer = null;
    if (now.servers.some((s) => s.server_id === server.id)) return;
    now.servers.push({
      server_id: server.id, slug: server.slug, name: server.name, command_line: server.command_line,
      installed: false, enabled: server.enabled,
    });
  }
</script>

{#snippet delivery(row: { name: string; installed: boolean }, single = false)}
  <SelectInput
    aria-label={m.skills_delivery({ name: row.name })}
    fluid={false}
    disabled={saving || single}
    bind:value={() => (row.installed ? 'installed' : 'available'), (v) => (row.installed = v === 'installed')}
  >
    <option value="available">{m.skills_available()}</option>
    <option value="installed">{m.skills_installed()}</option>
  </SelectInput>
{/snippet}

{#if loadError}
  <ReadFailure title={m.skills_profile_load_failed()} error={loadError} onretry={() => void load(profileId)} />
{:else if !now}
  <Skeleton variant="card" />
{:else}
  <section class="card p-5 mb-6">
    <h2 class="font-medium text-(--text-primary)">{m.a2a_skills()}</h2>
    <p class="text-xs text-(--text-secondary) mt-1 mb-3">{m.skills_mode_help()}</p>
    <SegmentedControl label={m.skills_mode_label()} options={MODE_OPTIONS} bind:value={now.skills_mode} />
    <p class="text-xs text-(--text-secondary) mt-2">{modeMeans(now.skills_mode)}</p>

    <h3 class="text-sm font-medium text-(--text-primary) mt-5">{m.skills_approved_list()}</h3>
    {#if now.skills.length === 0}
      <p class="text-xs text-(--text-secondary) mt-1"><RichText text={m.skills_approved_none()} links={{ library: thref(slug, '/skills?tab=library') }} /></p>
    {:else}
      <ul class="divide-y divide-(--border) mt-1">
        {#each now.skills as s, i (s.skill_id)}
          <li class="py-2.5 flex items-center justify-between gap-4" data-testid="approved-skill">
            <div class="min-w-0">
              <p class="text-sm text-(--text-primary)">{s.name}</p>
              <p class="text-xs text-(--text-tertiary)">{sourceLabel(s)}</p>
              {#if s.newer}<p class="text-xs text-(--warning-text)">{m.skills_newer()}</p>{/if}
            </div>
            <div class="flex items-center gap-3 shrink-0">
              {@render delivery(s, isSingleFile(s.name))}
              <button type="button" disabled={saving} onclick={() => now?.skills.splice(i, 1)} class="text-xs text-(--error-text) hover:underline" aria-label={m.skills_remove_name({ name: s.name })}>{m.common_remove()}</button>
            </div>
          </li>
        {/each}
      </ul>
    {/if}
    <div class="mt-3 max-w-sm"><EntityPicker label={m.skills_add_title()} placeholder={m.skills_add_placeholder()} search={searchSkills} bind:value={pickedSkill} onselect={addSkill} disabled={saving} /></div>
    <FormError message={addError} severity="warning" class="mt-2" />
  </section>

  <section class="card p-5 mb-6">
    <h2 class="font-medium text-(--text-primary)">{m.portal_my_access_local_mcp()}</h2>
    <p class="text-xs text-(--text-secondary) mt-1 mb-3">
      {m.skills_local_help()}
    </p>
    <SegmentedControl label={m.skills_local_mode()} options={MODE_OPTIONS} bind:value={now.local_mcp_mode} />
    <p class="text-xs text-(--text-secondary) mt-2">{modeMeans(now.local_mcp_mode)}</p>

    <h3 class="text-sm font-medium text-(--text-primary) mt-5">{m.skills_approved_list()}</h3>
    {#if now.servers.length === 0}
      <p class="text-xs text-(--text-secondary) mt-1"><RichText text={m.skills_local_none()} links={{ library: thref(slug, '/skills?tab=mcp') }} /></p>
    {:else}
      <ul class="divide-y divide-(--border) mt-1">
        {#each now.servers as s, i (s.server_id)}
          <li class="py-2.5 flex items-center justify-between gap-4" data-testid="approved-server">
            <div class="min-w-0">
              <p class="text-sm text-(--text-primary)">{s.name}</p>
              <p class="text-xs font-mono text-(--text-tertiary) break-all">{s.command_line}</p>
              {#if !s.enabled}<p class="text-xs text-(--warning-text)">{m.skills_local_off()}</p>{/if}
            </div>
            <div class="flex items-center gap-3 shrink-0">
              {@render delivery(s)}
              <button type="button" disabled={saving} onclick={() => now?.servers.splice(i, 1)} class="text-xs text-(--error-text) hover:underline" aria-label={m.skills_remove_name({ name: s.name })}>{m.common_remove()}</button>
            </div>
          </li>
        {/each}
      </ul>
    {/if}
    <div class="mt-3 max-w-sm"><EntityPicker label={m.skills_local_add()} placeholder={m.skills_local_add_placeholder()} search={searchServers} bind:value={pickedServer} onselect={addServer} disabled={saving} /></div>
  </section>

  {#if outdated}
    <Callout severity="warning" title={m.skills_outdated()}>
      {m.skills_outdated_unsaved()} <button type="button" class="text-(--accent) hover:underline" onclick={() => load(profileId)}>{m.skills_outdated_reload()}</button>
    </Callout>
  {/if}
  {#if dirty}
    <SaveBar {saving} ondiscard={discard} onsave={save} />
  {/if}
{/if}
