<script lang="ts">
  /**
   * A Portal & clients profile's content — what it hides in the portal, and the
   * clients the portal and the CLI
   * offer the workspaces on this profile, and what their developers' sandbox
   * may reach besides the gateway. Every change saves at once.
   */
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';
  import Tabs from '#lib/components/Tabs.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import PersonalKeys from '#lib/components/clients/PersonalKeys.svelte';
  import SandboxRequirementEditor from '#lib/components/clients/SandboxRequirementEditor.svelte';
  import SettingRows from '#lib/components/forms/SettingRows.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import AttachmentsEditor from '#lib/components/destinations/AttachmentsEditor.svelte';
  import DefaultImageEditor from '#lib/components/clients/DefaultImageEditor.svelte';
  import PresetsEditor from '#lib/components/clients/PresetsEditor.svelte';
  import type { Attachment } from '#lib/destinationAttachments.js';
  import type { components } from '#lib/generated/api-types.js';

  type Content = components['schemas']['ClientAccessResponse'];
  type DestinationList = components['schemas']['DestinationList'];
  type Body = components['schemas']['UpdateClientAccessRequest'];
  interface Props {
    profileId: string;
  }

  let { profileId }: Props = $props();

  type AccessTab = 'clients' | 'sandbox' | 'pages';
  const TABS = ['clients', 'sandbox', 'pages'] as const satisfies readonly AccessTab[];
  type PortalPage = components['schemas']['PortalPage'];
  /** What a profile can hide in the portal, as the tab lists it: each switch
   *  is worded for everything it takes away. */
  const PAGES: { page: PortalPage; label: string; description: string }[] = [
    {
      page: 'sessions',
      label: 'Hide conversations',
      description:
        'The Sessions page and all conversation content: request details, media and tool definitions. The Requests page, unless hidden too, then lists each request with its model, tokens, cost and status only, and a request does not open.',
    },
    {
      page: 'requests',
      label: 'Hide the Requests page',
      description:
        'The list of requests (model, tokens, cost, status). Conversations stay readable on the Sessions page unless they are hidden too.',
    },
    {
      page: 'activity',
      label: 'Hide the activity explorer',
      description:
        'The page that shows what a member did around one session or request, as a graph and a timeline, and the Explore links that open it.',
    },
  ];
  /** Why a page is not available whatever its own switch says; `null` when its
   *  switch decides. The explorer shows conversations and requests together. */
  function withheld(page: PortalPage, hidden: readonly PortalPage[]): string | null {
    if (page !== 'activity') return null;
    const [conversations, requests] = [hidden.includes('sessions'), hidden.includes('requests')];
    if (!conversations && !requests) return null;
    const what = conversations && requests ? 'conversations and the Requests page are' : conversations ? 'conversations are' : 'the Requests page is';
    return `Not available while ${what} hidden: it shows both.`;
  }
  const tab = useTabState<AccessTab>(TABS, 'clients');

  // INVARIANT: `content` is the profile shown (`profileId`), or `null`. It is
  // held as one visit of that profile (`KeyedContent`): a read or a save
  // issued under an earlier visit is dropped when it lands, and nothing is
  // saved while a profile loads — so a change is never computed from one
  // profile's list and written to another.
  const shown = new KeyedContent<Content>();
  const content = $derived(shown.value);
  let lists = $state<DestinationList[]>([]);
  let loading = $state(true);
  let saving = $state(false);

  const attachments = $derived<Attachment[]>(
    (content?.destinations ?? []).map((d) => ({ list_id: d.list_id, mode: d.mode })),
  );
  const offered = $derived((content?.clients ?? []).filter((c) => c.offered).length);

  async function load(id: string) {
    const visit = shown.show(id);
    loading = true;
    const [access, all] = await Promise.all([
      adminApi.GET('/api/v1/admin/profiles/{id}/client-access', { params: { path: { id } } }),
      adminApi.GET('/api/v1/admin/destination-lists', { params: { query: { limit: 500 } } }),
    ]);
    // Another profile was opened, or this one again, while it loaded.
    if (!shown.land(visit, access.data ?? null)) return;
    loading = false;
    if (access.error) {
      toast.error('Failed to load the profile', { body: extractError(access.error), code: extractErrorCode(access.error) ?? undefined });
    }
    lists = all.data?.items ?? [];
  }

  /** Saves one change; whether it was saved. */
  async function update(body: Body, done: string): Promise<boolean> {
    const id = shown.key;
    if (loading || saving || !id) return false;
    const visit = shown.visit;
    saving = true;
    const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}/client-access', {
      params: { path: { id } },
      body,
    });
    saving = false;
    // The view has moved on: this answer is an earlier visit's content.
    if (!shown.isCurrent(visit)) return !error;
    if (error) {
      toast.error('Failed to save the profile', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return false;
    }
    if (data) shown.land(visit, data);
    toast.success(done);
    return true;
  }

  function setOffered(id: string, on: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    const ids = content.clients.filter((c) => (c.id === id ? on : c.offered)).map((c) => c.id);
    return update({ clients: ids }, on ? 'Client enabled' : 'Client disabled');
  }

  /** Hide or show one page; the others stay as they are. */
  function setHidden(page: PortalPage, hide: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    const pages = content.hidden_pages.filter((p) => p !== page);
    if (hide) pages.push(page);
    return update({ hidden_pages: pages }, hide ? 'Hidden in the portal' : 'Shown in the portal');
  }

  /** Show or hide the experts' alerts on this profile's workspaces' sessions. */
  function setAlertsShown(shown: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update({ alerts_shown: shown }, shown ? 'Alerts shown in the portal' : 'Alerts hidden in the portal');
  }

  /** Let this profile's members download their sessions, or not. */
  function setSessionExport(allowed: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update(
      { allow_session_export: allowed },
      allowed ? 'Session export allowed in the portal' : 'Session export not allowed in the portal',
    );
  }

  /** Let this profile's members' `ssai` update itself unasked, or not. */
  function setCliAutoUpdate(on: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update(
      { cli_auto_update: on },
      on ? 'The CLI updates itself' : 'The CLI asks before it updates',
    );
  }

  /** Name in My access what this profile's workspaces do not have, or not. */
  function setNamesShown(on: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update(
      { names_shown: on },
      on ? 'My access names what members can ask for' : 'My access no longer names what members can ask for',
    );
  }

  /** Offer every client, or none, in one save. */
  function setAll(on: boolean) {
    if (!content) return;
    void update({ clients: on ? content.clients.map((c) => c.id) : [] }, on ? 'Every client offered' : 'No client offered');
  }

  async function developerDefaults() {
    const id = shown.key;
    if (loading || saving || !id) return;
    const visit = shown.visit;
    saving = true;
    const { error } = await adminApi.POST('/api/v1/admin/profiles/{id}/actions/attach-developer-defaults', {
      params: { path: { id } },
    });
    saving = false;
    if (!shown.isCurrent(visit)) return;
    if (error) {
      toast.error('Failed to attach the developer defaults', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success('Developer defaults attached');
    await load(id);
  }

  // The profile shown is the only thing that reloads it.
  $effect(() => {
    const id = profileId;
    untrack(() => void load(id));
  });
</script>

<Tabs
  tabs={[
    { id: 'clients', label: 'Clients' },
    { id: 'sandbox', label: 'Sandbox' },
    { id: 'pages', label: 'Portal pages' },
  ]}
  active={tab.current}
  onchange={(t: string) => (tab.current = t as AccessTab)}
/>

<div class="mt-4 space-y-4 max-w-4xl">
  {#if loading}
    <div class="rounded-lg border border-(--border) bg-(--bg-card) p-4"><Skeleton variant="row" /></div>
  {:else if !content}
    <EmptyState title="Profile not loaded" body="The profile's clients and sandbox could not be read. Reload the page to try again." />
  {:else if tab.current === 'clients'}
    <div class="rounded-lg border border-(--border) bg-(--bg-card)">
      <div class="px-5 py-3 flex items-start justify-between gap-4 text-xs text-(--text-secondary) border-b border-(--border)">
        <span>
          {offered} of {content.clients.length} clients offered. A client marked <strong>new</strong> was added
          after this profile was created and is not offered yet: one a later release ships, on every profile
          that existed before it; one you create, on every profile but the Default of that moment, which offers it.
        </span>
        <span class="shrink-0 flex items-center gap-3">
          <button
            onclick={() => setAll(true)}
            disabled={saving || offered === content.clients.length}
            class="text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
          >Offer all</button>
          <button
            onclick={() => setAll(false)}
            disabled={saving || offered === 0}
            class="text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
          >Offer none</button>
        </span>
      </div>
      <SettingRows>
        {#each content.clients as c (c.id)}
          <div data-testid="client-access-row" data-client={c.id}>
            <ToggleSetting
              label={c.label}
              description={c.id}
              value={c.offered}
              disabled={saving}
              save={(v) => setOffered(c.id, v)}
            >
              {#snippet labelSuffix()}
                {#if c.is_new}
                  <span class="ml-2 px-1.5 py-0.5 text-[10px] rounded-sm bg-(--info-bg) text-(--info-text) border border-(--info-border)">new</span>
                {/if}
              {/snippet}
            </ToggleSetting>
          </div>
        {/each}
      </SettingRows>
    </div>
  {:else if tab.current === 'pages'}
    <div class="rounded-lg border border-(--border) bg-(--bg-card)" data-testid="client-access-pages">
      <div class="px-5 py-3 text-xs text-(--text-secondary) border-b border-(--border)">
        Each is hidden for a member only when <strong>every</strong> workspace they belong to is on a profile
        that hides it: someone in a workspace that shows it keeps it. A member of no workspace follows the
        Default. The gateway withholds what is hidden, not only the portal's entry for it; usage figures —
        counts, tokens, spend — stay.
      </div>
      <SettingRows>
        {#each PAGES as p (p.page)}
          {const why = $derived(withheld(p.page, content.hidden_pages))}
          <div data-testid="client-access-page" data-page={p.page}>
            <ToggleSetting
              label={p.label}
              description={why ? `${p.description} ${why}` : p.description}
              value={why !== null || content.hidden_pages.includes(p.page)}
              disabled={saving || why !== null}
              save={(v) => setHidden(p.page, v)}
            />
          </div>
        {/each}
      </SettingRows>
      <div class="px-5 py-3 text-xs text-(--text-secondary) border-y border-(--border)">
        This one follows the workspace of each session. Members do not see these alerts on the sessions of a workspace
        with this profile, even when another of their workspaces shows them.
      </div>
      <SettingRows>
        <div data-testid="client-access-alerts">
          <ToggleSetting
            label="Show expert alerts"
            description="The level of a session and of its sub-agents counts what the experts found and what an administrator flagged. Members never see an expert's name, score or note. Off: only what the guardrail and the tool rules found counts."
            value={content.alerts_shown}
            disabled={saving}
            save={(v) => setAlertsShown(v)}
          />
        </div>
        <div data-testid="client-access-allow-session-export">
          <ToggleSetting
            label="Allow session export"
            description="Members may download their sessions as JSON, at any redaction level. Like the pages, decided by every workspace a member belongs to: allowed only where all of them allow it."
            value={content.allow_session_export}
            disabled={saving}
            save={(v) => setSessionExport(v)}
          />
        </div>
        <div data-testid="client-access-cli-auto-update">
          <ToggleSetting
            label="Update the CLI automatically"
            description="Members' ssai installs each newer version the gateway ships on its next provision, its daily sync, or after a run on a day nothing else checked, without asking, and when the gateway no longer supports it, updates and runs the command again. Like the pages, decided by every workspace a member belongs to: on only where all of them turn it on."
            value={content.cli_auto_update}
            disabled={saving}
            save={(v) => setCliAutoUpdate(v)}
          />
        </div>
        <div data-testid="client-access-names-shown">
          <ToggleSetting
            label="Name what members can ask for"
            description="My access in the portal names the models, MCP servers and AI clients a member's workspace does not have, and members choose from them in Ask for access. Off: it names none of them and gives no number, and members ask by name."
            value={content.names_shown}
            disabled={saving}
            save={(v) => setNamesShown(v)}
          />
        </div>
      </SettingRows>
    </div>
  {:else}
    <div class="rounded-lg border border-(--border) bg-(--bg-card) p-5 space-y-3">
      <div class="flex items-start justify-between gap-3">
        <div>
          <h3 class="text-sm font-semibold text-(--text-primary)">Workspace network profile</h3>
          <p class="text-xs text-(--text-secondary)">
            What the developers' sandbox may reach besides the gateway, unless a run picks another profile. A
            destination passes when an allowed list names it and no blocked list does; anything else is refused, and
            the gateway is always reachable. The Internet list, allowed on a new profile, is every public address and
            nothing private: a list naming an internal host beside it reaches that host. A list is shared: editing its
            entries reaches every profile that attaches it.
          </p>
        </div>
        <button
          onclick={developerDefaults}
          disabled={saving}
          class="shrink-0 px-3 py-1.5 text-xs border border-(--border) text-(--text-secondary) hover:text-(--text-primary) rounded-lg transition-colors disabled:opacity-50"
        >Use the developer defaults</button>
      </div>
      <AttachmentsEditor
        {lists}
        value={attachments}
        disabled={saving}
        emptyText="Nothing attached: the sandbox reaches the gateway only. The developer defaults allow the package and container registries and GitHub, and block paste sites."
        onchange={(next: Attachment[]) => update({ destinations: next }, 'Sandbox destinations saved')}
      />
    </div>
    {#key `${shown.key}:${JSON.stringify(content.presets)}`}
      <PresetsEditor
        value={content.presets}
        disabled={saving}
        onsave={(next) => update({ presets: next }, 'Network presets saved')}
      />
    {/key}
    {#key `${shown.key}:${JSON.stringify(content.settings)}`}
      <SandboxRequirementEditor
        settings={content.settings}
        disabled={saving}
        onsave={(settings) => update({ settings }, 'Sandbox setting saved')}
      />
    {/key}
    <div class="rounded-lg border border-(--border) bg-(--bg-card)">
      <SettingRows>
        <ToggleSetting
          label="Let developers add their own network profiles"
          description="On: a developer can write network profiles on their computer and choose one for a run. One that builds on a profile of yours keeps your blocks; one that stands alone can open more. Off: developers use only the profiles you offer."
          value={content.settings.local_profiles}
          disabled={saving}
          save={(v) => update({ settings: { local_profiles: v } }, 'Sandbox setting saved')}
        />
        <ToggleSetting
          label="Show me the network profiles developers make"
          description="When a run uses one that opens more than the workspace's profile, the audit trail records its name and what it opens. The developer is told. Needs the setting above."
          value={content.settings.own_profiles_shown}
          disabled={saving || !content.settings.local_profiles}
          save={(v) => update({ settings: { own_profiles_shown: v } }, 'Sandbox setting saved')}
        >
          {#snippet labelSuffix()}
            {#if content.settings.local_profiles && content.settings.own_profiles_shown}
              <a
                class="shrink-0 text-xs font-normal text-(--accent) hover:underline"
                href={thref(page.params.slug ?? '', '/admin-audit?tab=portal&action=portal_network_profile.use')}
              >See the ones used</a>
            {/if}
          {/snippet}
        </ToggleSetting>
        <ToggleSetting
          label="Refuse ssai run --sandbox off"
          description="On: ssai run starts a tool only in the sandbox. Off: a developer can turn the sandbox off for a run. Always on while “Ask for the sandbox” is at Enforce. On Windows, a developer first runs ssai sandbox setup once. This prevents mistakes; it does not stop the owner of the computer."
          value={content.settings.require_sandbox}
          disabled={saving || content.settings.requirement === 'enforce'}
          save={(v) => update({ settings: { require_sandbox: v } }, 'Sandbox setting saved')}
        />
        <ToggleSetting
          label="Allow the container sandbox"
          description="On: on Linux, developers can run the agent in a container, with ssai run --sandbox docker. It needs rootless Podman, and its network is limited as in the native sandbox. Off: only the native sandbox runs."
          value={content.settings.docker_tier}
          disabled={saving}
          save={(v) => update({ settings: { docker_tier: v } }, 'Sandbox setting saved')}
        />
      </SettingRows>
    </div>
    <div class="rounded-lg border border-(--border) bg-(--bg-card)">
      <SettingRows>
        <ToggleSetting
          label="No personal API keys"
          description={content.settings.requirement === 'enforce'
            ? 'On: nobody makes an API key for themselves in the portal, and no manager makes one for a member. ssai gets the keys that tools need. Keys made before work until you revoke them. Service accounts do not change.'
            : 'First set “Ask for the sandbox”, above, to Enforce. Without it, a key taken from ssai would work anywhere.'}
          value={content.settings.no_personal_keys}
          disabled={saving || content.settings.requirement !== 'enforce'}
          save={(v) => update({ settings: { no_personal_keys: v } }, 'API key setting saved')}
        />
        {#if content.settings.no_personal_keys && shown.key}
          <PersonalKeys profileId={shown.key} version={content} />
        {/if}
      </SettingRows>
    </div>
    {#if content.settings.docker_tier}
      {#key `${shown.key}:${JSON.stringify(content.settings.default_image ?? null)}`}
        <DefaultImageEditor
          value={content.settings.default_image ?? null}
          disabled={saving}
          onsave={(next) =>
            update({ settings: { default_image: next } }, next ? 'Default image saved' : 'Default image removed')}
        />
      {/key}
    {/if}
  {/if}
</div>
