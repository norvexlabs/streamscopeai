<script lang="ts">
  /**
   * A Portal & clients profile's content — what it hides in the portal, and the
   * clients the portal and the CLI
   * offer the workspaces on this profile, and what their developers' sandbox
   * may reach besides the gateway. Every change saves at once.
   */
  import { onMount, untrack } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';
  import Tabs from '#lib/components/Tabs.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import PersonalKeys from '#lib/components/clients/PersonalKeys.svelte';
  import SandboxRequirementEditor from '#lib/components/clients/SandboxRequirementEditor.svelte';
  import SettingRows from '#lib/components/forms/SettingRows.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import AttachmentsEditor from '#lib/components/destinations/AttachmentsEditor.svelte';
  import DefaultImageEditor from '#lib/components/clients/DefaultImageEditor.svelte';
  import PresetsEditor from '#lib/components/clients/PresetsEditor.svelte';
  import type { Attachment } from '#lib/destinationAttachments.js';
  import type { components } from '#lib/generated/api-types.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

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
      label: m.client_access_hide_sessions(),
      description:
        m.client_access_hide_sessions_desc(),
    },
    {
      page: 'requests',
      label: m.client_access_hide_requests(),
      description:
        m.client_access_hide_requests_desc(),
    },
    {
      page: 'activity',
      label: m.client_access_hide_activity(),
      description:
        m.client_access_hide_activity_desc(),
    },
  ];
  /** Why a page is not available whatever its own switch says; `null` when its
   *  switch decides. The explorer shows conversations and requests together. */
  function withheld(page: PortalPage, hidden: readonly PortalPage[]): string | null {
    if (page !== 'activity') return null;
    const [conversations, requests] = [hidden.includes('sessions'), hidden.includes('requests')];
    if (conversations && requests) return m.client_access_withheld_both();
    if (conversations) return m.client_access_withheld_sessions();
    return requests ? m.client_access_withheld_requests() : null;
  }
  const tab = useTabState<AccessTab>(TABS, 'clients');

  // INVARIANT: `content` is the profile shown (`profileId`), or `null`. It is
  // held as one visit of that profile (`KeyedContent`): a read or a save
  // issued under an earlier visit is dropped when it lands, and nothing is
  // saved while a profile loads — so a change is never computed from one
  // profile's list and written to another.
  const shown = new KeyedContent<Content>();
  const content = $derived(shown.value);
  let failure = $state('');
  let lists = $state<DestinationList[] | null>(null);
  let listsFailure = $state('');
  let loading = $state(true);
  let saving = $state(false);

  const attachments = $derived<Attachment[]>(
    (content?.destinations ?? []).map((d) => ({ list_id: d.list_id, mode: d.mode })),
  );
  const offered = $derived((content?.clients ?? []).filter((c) => c.offered).length);

  async function load(id: string) {
    const visit = shown.show(id);
    loading = true;
    await read(id, visit);
    if (shown.isCurrent(visit)) loading = false;
  }

  /** Reads the profile again under the visit it is shown in: what is typed and
   *  not saved stays. */
  async function read(id: string, visit: number) {
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/client-access', { params: { path: { id } } });
    // Another profile was opened, or this one again, while it loaded.
    if (!shown.isCurrent(visit)) return;
    failure = error ? extractError(error) : '';
    if (data) shown.land(visit, data);
    else if (content) toast.error(m.client_access_err_load(), { body: failure });
  }

  /** The organization's lists, the same for every profile. */
  async function loadLists() {
    try {
      lists = await fetchAllPages<DestinationList>((offset, limit) =>
        adminApi.GET('/api/v1/admin/destination-lists', { params: { query: { offset, limit } } }));
      listsFailure = '';
    } catch (e: unknown) {
      listsFailure = extractError(e);
    }
  }
  onMount(() => void loadLists());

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
      toast.error(m.client_access_err_save(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return false;
    }
    if (data) shown.land(visit, data);
    toast.success(done);
    return true;
  }

  function setOffered(id: string, on: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update({ clients: { [id]: on } }, on ? m.client_access_client_on() : m.client_access_client_off());
  }

  /** Hide or show one page; the others stay as they are. */
  function setHidden(page: PortalPage, hide: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update({ hidden_pages: { [page]: hide } }, hide ? m.client_access_hidden() : m.client_access_shown());
  }

  /** Show or hide the experts' alerts on this profile's workspaces' sessions. */
  function setAlertsShown(shown: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update({ alerts_shown: shown }, shown ? m.client_access_alerts_on() : m.client_access_alerts_off());
  }

  /** Let this profile's members download their sessions, or not. */
  function setSessionExport(allowed: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update(
      { allow_session_export: allowed },
      allowed ? m.client_access_export_on() : m.client_access_export_off(),
    );
  }

  /** Let this profile's members' `ssai` update itself unasked, or not. */
  function setCliAutoUpdate(on: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update(
      { cli_auto_update: on },
      on ? m.client_access_cli_auto() : m.client_access_cli_asks(),
    );
  }

  /** Name in My access what this profile's workspaces do not have, or not. */
  function setNamesShown(on: boolean): Promise<boolean> {
    if (!content) return Promise.resolve(false);
    return update(
      { names_shown: on },
      on ? m.client_access_names_on() : m.client_access_names_off(),
    );
  }

  /** Offer every client, or none, in one save. */
  function setAll(on: boolean) {
    if (!content) return;
    void update({ clients: Object.fromEntries(content.clients.map((c) => [c.id, on])) }, on ? m.client_access_all_offered() : m.client_access_none_offered());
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
      toast.error(m.client_access_err_defaults(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.client_access_defaults_attached());
    await read(id, visit);
  }

  // The profile shown is the only thing that reloads it.
  $effect(() => {
    const id = profileId;
    untrack(() => void load(id));
  });
</script>

<Tabs
  tabs={[
    { id: 'clients', label: m.clients_page_title() },
    { id: 'sandbox', label: m.client_access_tab_sandbox() },
    { id: 'pages', label: m.client_access_tab_pages() },
  ]}
  active={tab.current}
  onchange={(t: string) => (tab.current = t as AccessTab)}
/>

<div class="mt-4 space-y-4 max-w-4xl">
  {#if loading}
    <Skeleton variant="row" count={4} />
  {:else if !content}
    <ReadFailure title={m.client_access_err_load()} error={failure} onretry={() => void load(profileId)} />
  {:else if tab.current === 'clients'}
    <div class="card">
      <div class="px-5 py-3 flex items-start justify-between gap-4 text-xs text-(--text-secondary) border-b border-(--border)">
        <span>
          <RichText text={m.client_access_offered({ offered, total: content.clients.length })} />
        </span>
        <span class="shrink-0 flex items-center gap-3">
          <button
            type="button"
            onclick={() => setAll(true)}
            disabled={saving || offered === content.clients.length}
            class="text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
          >{m.client_access_offer_all()}</button>
          <button
            type="button"
            onclick={() => setAll(false)}
            disabled={saving || offered === 0}
            class="text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
          >{m.client_access_offer_none()}</button>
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
                  <TagBadge color="blue">{m.client_access_new()}</TagBadge>
                {/if}
              {/snippet}
            </ToggleSetting>
          </div>
        {/each}
      </SettingRows>
    </div>
  {:else if tab.current === 'pages'}
    <div class="card" data-testid="client-access-pages">
      <div class="px-5 py-3 text-xs text-(--text-secondary) border-b border-(--border)">
        <RichText text={m.client_access_pages_intro()} />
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
        {m.client_access_alerts_scope()}
      </div>
      <SettingRows>
        <div data-testid="client-access-alerts">
          <ToggleSetting
            label={m.client_access_alerts()}
            description={m.client_access_alerts_desc()}
            value={content.alerts_shown}
            disabled={saving}
            save={(v) => setAlertsShown(v)}
          />
        </div>
        <div data-testid="client-access-allow-session-export">
          <ToggleSetting
            label={m.client_access_export()}
            description={m.client_access_export_desc()}
            value={content.allow_session_export}
            disabled={saving}
            save={(v) => setSessionExport(v)}
          />
        </div>
        <div data-testid="client-access-cli-auto-update">
          <ToggleSetting
            label={m.client_access_cli_update()}
            description={m.client_access_cli_update_desc()}
            value={content.cli_auto_update}
            disabled={saving}
            save={(v) => setCliAutoUpdate(v)}
          />
        </div>
        <div data-testid="client-access-names-shown">
          <ToggleSetting
            label={m.client_access_names()}
            description={m.client_access_names_desc()}
            value={content.names_shown}
            disabled={saving}
            save={(v) => setNamesShown(v)}
          />
        </div>
      </SettingRows>
    </div>
  {:else}
    <div class="card p-5 space-y-3">
      <div class="flex items-start justify-between gap-3">
        <div>
          <h3 class="text-sm font-semibold text-(--text-primary)">{m.client_access_network()}</h3>
          <p class="text-xs text-(--text-secondary)">
            {m.client_access_network_desc()}
          </p>
        </div>
        <button
          type="button"
          onclick={developerDefaults}
          disabled={saving}
          class="btn-secondary shrink-0"
        >{m.client_access_use_defaults()}</button>
      </div>
      {#if listsFailure}
        <ReadFailure title={m.destinations_load_failed()} error={listsFailure} onretry={() => void loadLists()} />
      {:else if !lists}
        <Skeleton variant="row" />
      {:else}
        <AttachmentsEditor
          {lists}
          value={attachments}
          disabled={saving}
          emptyText={m.client_access_nothing_attached()}
          onchange={(next: Attachment[]) => update({ destinations: next }, m.client_access_destinations_saved())}
        />
      {/if}
    </div>
    {#key `${shown.key}:${JSON.stringify(content.presets)}`}
      <PresetsEditor
        value={content.presets}
        disabled={saving}
        onsave={(next) => update({ presets: next }, m.client_access_presets_saved())}
      />
    {/key}
    {#key `${shown.key}:${JSON.stringify(content.settings)}`}
      <SandboxRequirementEditor
        settings={content.settings}
        disabled={saving}
        onsave={(settings) => update({ settings }, m.client_access_sandbox_saved())}
      />
    {/key}
    <div class="card">
      <SettingRows>
        <ToggleSetting
          label={m.client_access_own_profiles()}
          description={m.client_access_own_profiles_desc()}
          value={content.settings.local_profiles}
          disabled={saving}
          save={(v) => update({ settings: { local_profiles: v } }, m.client_access_sandbox_saved())}
        />
        <ToggleSetting
          label={m.client_access_show_profiles()}
          description={m.client_access_show_profiles_desc()}
          value={content.settings.own_profiles_shown}
          disabled={saving || !content.settings.local_profiles}
          save={(v) => update({ settings: { own_profiles_shown: v } }, m.client_access_sandbox_saved())}
        >
          {#snippet labelSuffix()}
            {#if content.settings.local_profiles && content.settings.own_profiles_shown}
              <a
                class="shrink-0 text-xs font-normal text-(--accent) hover:underline"
                href={thref(page.params.slug ?? '', '/admin-audit?tab=portal&action=portal_network_profile.use')}
              >{m.client_access_see_profiles()}</a>
            {/if}
          {/snippet}
        </ToggleSetting>
        <ToggleSetting
          label={m.client_access_require_sandbox()}
          description={m.client_access_require_sandbox_desc()}
          value={content.settings.require_sandbox}
          disabled={saving || content.settings.requirement === 'enforce'}
          save={(v) => update({ settings: { require_sandbox: v } }, m.client_access_sandbox_saved())}
        />
        <ToggleSetting
          label={m.client_access_container()}
          description={m.client_access_container_desc()}
          value={content.settings.docker_tier}
          disabled={saving}
          save={(v) => update({ settings: { docker_tier: v } }, m.client_access_sandbox_saved())}
        />
      </SettingRows>
    </div>
    <div class="card">
      <SettingRows>
        <ToggleSetting
          label={m.client_access_no_keys()}
          description={content.settings.requirement === 'enforce'
            ? m.client_access_no_keys_desc()
            : m.client_access_no_keys_first()}
          value={content.settings.no_personal_keys}
          disabled={saving || content.settings.requirement !== 'enforce'}
          save={(v) => update({ settings: { no_personal_keys: v } }, m.client_access_keys_saved())}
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
            update({ settings: { default_image: next } }, next ? m.client_access_image_saved() : m.client_access_image_removed())}
        />
      {/key}
    {/if}
  {/if}
</div>
