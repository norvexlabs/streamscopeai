<script lang="ts">
  // A skills & local MCP profile's content: a mode for each, and what is
  // approved. Two cards, one save bar.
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
    if (error || !data) loadError = extractError(error, 'Failed to load the profile');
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
    saving = true;
    const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}/skills-mcp', {
      params: { path: { id: profileId } },
      body: update,
    });
    saving = false;
    if (error || !data) {
      if (extractErrorCode(error) === 'profile_changed') outdated = true;
      else toast.error('Failed to save the profile', { body: extractError(error) });
      return;
    }
    show(data);
    toast.success('Profile saved');
  }

  const modeMeans = (m: Mode) => TRUST_MODES.find((t) => t.id === m)?.means ?? '';
  const MODE_OPTIONS = TRUST_MODES.map(({ id, label }) => ({ value: id, label }));

  // ── Add ──
  let foundSkills = new Map<string, Skill>();
  let foundServers = new Map<string, Server>();
  let pickedSkill = $state<PickerItem | null>(null);
  let pickedServer = $state<PickerItem | null>(null);

  async function searchSkills(search: string): Promise<PickerItem[]> {
    const { data } = await adminApi.GET('/api/v1/admin/skills', { params: { query: { search: search || undefined, limit: 20 } } });
    foundSkills = new Map((data?.items ?? []).map((s) => [s.id, s]));
    return (data?.items ?? []).map((s) => ({ id: s.id, label: s.name, sublabel: s.publisher || sourceLabel(s) }));
  }

  async function searchServers(search: string): Promise<PickerItem[]> {
    const { data } = await adminApi.GET('/api/v1/admin/local-mcp-servers', { params: { query: { limit: 200 } } });
    foundServers = new Map((data?.items ?? []).map((s) => [s.id, s]));
    const q = search.trim().toLowerCase();
    return (data?.items ?? [])
      .filter((s) => `${s.name} ${s.slug}`.toLowerCase().includes(q))
      .map((s) => ({ id: s.id, label: s.name, sublabel: s.slug }));
  }

  function addSkill(item: PickerItem | null) {
    addError = '';
    const skill = item && foundSkills.get(item.id);
    if (!skill || !now) return;
    pickedSkill = null;
    if (now.skills.some((s) => s.name === skill.name)) {
      addError = `A skill named ${skill.name} is approved here already: remove it first.`;
      return;
    }
    // Only what was opened can be approved: its files are here.
    const version = skill.versions.find((v) => v.fetched);
    if (!version) {
      addError = `Nobody has opened ${skill.name} yet: review it in the library, and approve it there.`;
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
    aria-label="How developers get {row.name}"
    fluid={false}
    disabled={saving || single}
    bind:value={() => (row.installed ? 'installed' : 'available'), (v) => (row.installed = v === 'installed')}
  >
    <option value="available">Available</option>
    <option value="installed">Installed for everyone</option>
  </SelectInput>
{/snippet}

{#if loadError}
  <FormError message={loadError} />
{:else if !now}
  <Skeleton variant="card" />
{:else}
  <section class="card p-5 mb-6">
    <h2 class="font-medium text-(--text-primary)">Skills</h2>
    <p class="text-xs text-(--text-secondary) mt-1 mb-3">What happens with a skill that is not approved below, from the developer's own folders or the project's.</p>
    <SegmentedControl label="Mode for skills" options={MODE_OPTIONS} bind:value={now.skills_mode} />
    <p class="text-xs text-(--text-secondary) mt-2">{modeMeans(now.skills_mode)}</p>

    <h3 class="text-sm font-medium text-(--text-primary) mt-5">Approved</h3>
    {#if now.skills.length === 0}
      <p class="text-xs text-(--text-secondary) mt-1">None yet. Review one in the <a href={thref(slug, '/skills?tab=library')} class="text-(--accent) hover:underline">library</a>, or add one you opened before.</p>
    {:else}
      <ul class="divide-y divide-(--border) mt-1">
        {#each now.skills as s, i (s.skill_id)}
          <li class="py-2.5 flex items-center justify-between gap-4" data-testid="approved-skill">
            <div class="min-w-0">
              <p class="text-sm text-(--text-primary)">{s.name}</p>
              <p class="text-xs text-(--text-tertiary)">{sourceLabel(s)}</p>
              {#if s.newer}<p class="text-xs text-(--warning-text)">The library holds a later version: review it there to move to it.</p>{/if}
            </div>
            <div class="flex items-center gap-3 shrink-0">
              {@render delivery(s, isSingleFile(s.name))}
              <button type="button" disabled={saving} onclick={() => now?.skills.splice(i, 1)} class="text-xs text-(--error-text) hover:underline" aria-label="Remove {s.name}">Remove</button>
            </div>
          </li>
        {/each}
      </ul>
    {/if}
    <div class="mt-3 max-w-sm"><EntityPicker label="Add a skill" placeholder="+ Add a skill" search={searchSkills} bind:value={pickedSkill} onselect={addSkill} disabled={saving} /></div>
    <FormError message={addError} severity="warning" class="mt-2" />
  </section>

  <section class="card p-5 mb-6">
    <h2 class="font-medium text-(--text-primary)">Local MCP servers</h2>
    <p class="text-xs text-(--text-secondary) mt-1 mb-3">
      Servers that run on the developer's machine. Those behind the gateway have their own grants, on the workspace page.
    </p>
    <SegmentedControl label="Mode for local MCP servers" options={MODE_OPTIONS} bind:value={now.local_mcp_mode} />
    <p class="text-xs text-(--text-secondary) mt-2">{modeMeans(now.local_mcp_mode)}</p>

    <h3 class="text-sm font-medium text-(--text-primary) mt-5">Approved</h3>
    {#if now.servers.length === 0}
      <p class="text-xs text-(--text-secondary) mt-1">None yet. Choose them in the <a href={thref(slug, '/skills?tab=mcp')} class="text-(--accent) hover:underline">MCP library</a>.</p>
    {:else}
      <ul class="divide-y divide-(--border) mt-1">
        {#each now.servers as s, i (s.server_id)}
          <li class="py-2.5 flex items-center justify-between gap-4" data-testid="approved-server">
            <div class="min-w-0">
              <p class="text-sm text-(--text-primary)">{s.name}</p>
              <p class="text-xs font-mono text-(--text-tertiary) break-all">{s.command_line}</p>
              {#if !s.enabled}<p class="text-xs text-(--warning-text)">Switched off under Gateways › MCP: nobody gets it.</p>{/if}
            </div>
            <div class="flex items-center gap-3 shrink-0">
              {@render delivery(s)}
              <button type="button" disabled={saving} onclick={() => now?.servers.splice(i, 1)} class="text-xs text-(--error-text) hover:underline" aria-label="Remove {s.name}">Remove</button>
            </div>
          </li>
        {/each}
      </ul>
    {/if}
    <div class="mt-3 max-w-sm"><EntityPicker label="Add a local MCP server" placeholder="+ Add a server" search={searchServers} bind:value={pickedServer} onselect={addServer} disabled={saving} /></div>
  </section>

  {#if outdated}
    <Callout severity="warning" title="This profile was changed since you opened it">
      Nothing was saved. <button type="button" onclick={() => load(profileId)} class="text-(--accent) hover:underline">Load it again</button>, then make your change.
    </Callout>
  {/if}
  {#if dirty}
    <SaveBar {saving} ondiscard={discard} onsave={save} />
  {/if}
{/if}
