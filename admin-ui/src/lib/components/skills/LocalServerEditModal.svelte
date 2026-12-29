<script lang="ts">
  /**
   * The local MCP server form: its slug, name and command line (command,
   * arguments, environment). Three uses, one form:
   * - `editing` null, no `adopt` → create a hand-typed server;
   * - `editing` a row → edit it;
   * - `adopt` → add a catalog entry's package as a local server, the command
   *   line prefilled from the package.
   * Creating and adopting also pick the profiles that approve the server.
   *
   * A pasted command line fills the command, argument and environment rows;
   * the rows stay what is saved.
   *
   * No secret is meant to be typed here: a variable that holds one is left
   * for each developer, who fills it in their own config. A variable loaded
   * as secret keeps the mark for as long as it exists on the server, so its
   * Secret box cannot be unticked.
   *
   * An edit sends only the fields that changed, and never the slug: it is
   * the server's key in every client config already written, so it is set
   * at creation and shown read-only afterwards.
   */
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { untrack } from 'svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import ProfileApprovalChecklist from '#lib/components/skills/ProfileApprovalChecklist.svelte';
  import { displayName } from '#lib/mcp/serverJson.js';
  import {
    MAX_ARGS,
    MAX_ENV,
    applyCommandLine,
    emptyLaunchForm,
    formFromLaunch,
    launchFromForm,
    launchProblem,
    sameLaunch,
    slugProblem,
    type LaunchForm,
  } from '#lib/mcp/localServer.js';
  import { parseCommandLine } from '#lib/mcp/parseCommandLine.js';

  type LocalServer = components['schemas']['McpLocalServer'];
  type LocalServerPatch = components['schemas']['UpdateMcpLocalServer'];
  type CatalogEntry = components['schemas']['McpCatalogEntry'];
  type CatalogPackage = components['schemas']['McpCatalogPackage'];

  interface Props {
    open: boolean;
    editing: LocalServer | null;
    /** The catalog package to add as a local server; wins over `editing`. */
    adopt?: { entry: CatalogEntry; pkg: CatalogPackage } | null;
    onclose: () => void;
    onsaved: () => void;
  }

  let { open, editing, adopt = null, onclose, onsaved }: Props = $props();

  let slug = $state('');
  let name = $state('');
  let description = $state('');
  let enabled = $state(true);
  let launch = $state<LaunchForm>(emptyLaunchForm());
  let selectedProfiles = $state<Set<string>>(new Set());
  let formError = $state('');
  let slugTaken = $state(false);
  /** Set by a save attempt: a variable row without a name then says so. */
  let namelessShown = $state(false);
  let saving = $state(false);

  /** The pasted command line, and what applying it last said. */
  let pasted = $state('');
  let pasteError = $state('');
  let pasteNote = $state('');

  const built = $derived(launchFromForm(launch));
  /** The row being edited; null while creating or adopting, where the slug is typed. */
  const edited = $derived(adopt ? null : editing);
  const title = $derived(
    adopt
      ? m.skills_server_adopt_title({ name: displayName(adopt.entry.server_json) })
      : editing
        ? m.skills_server_edit_title()
        : m.skills_server_new_title(),
  );

  const dirty = useDirtyForm();
  let snapshot = $state<string | null>(null);
  function fieldSignature() {
    return JSON.stringify([slug, name, description, enabled, launch, [...selectedProfiles].sort()]);
  }

  // Before the fields render: each binds to a key this sets.
  $effect.pre(() => {
    if (!open) {
      snapshot = null;
      return;
    }
    const row = editing;
    const from = adopt;
    untrack(() => {
      if (from) {
        // An empty slug is derived by the server from the document.
        slug = '';
        name = displayName(from.entry.server_json);
        description = '';
        enabled = true;
        launch = formFromLaunch(from.pkg.launch);
      } else if (row) {
        slug = row.slug;
        name = row.name;
        description = row.description ?? '';
        enabled = row.enabled;
        launch = formFromLaunch(row.launch);
      } else {
        slug = '';
        name = '';
        description = '';
        enabled = true;
        launch = emptyLaunchForm();
      }
      selectedProfiles = new Set();
      pasted = '';
      pasteError = '';
      pasteNote = '';
      formError = '';
      slugTaken = false;
      namelessShown = false;
      saving = false;
    });
    queueMicrotask(() => {
      snapshot = fieldSignature();
      dirty.markClean();
    });
  });

  $effect(() => {
    if (!open || snapshot === null) return;
    if (fieldSignature() !== snapshot) dirty.markDirty();
    else dirty.markClean();
  });

  function addArg() {
    launch.args = [...launch.args, ''];
  }
  function removeArg(i: number) {
    launch.args = launch.args.filter((_, j) => j !== i);
  }
  function addEnv() {
    launch.env = [...launch.env, { name: '', value: '', developerFilled: false, secret: false, locked: false }];
  }
  function removeEnv(i: number) {
    launch.env = launch.env.filter((_, j) => j !== i);
  }
  /** Leaving a variable to each developer clears the value typed for it. */
  function setDeveloperFilled(i: number, on: boolean) {
    launch.env[i].developerFilled = on;
    if (on) launch.env[i].value = '';
  }
  /** A secret is always left to each developer, and holds no value. */
  function setSecret(i: number, on: boolean) {
    launch.env[i].secret = on;
    if (on) {
      launch.env[i].developerFilled = true;
      launch.env[i].value = '';
    }
  }

  /** Fills the rows from the pasted line: its command and arguments replace
   *  the form's, its variables are merged in by name. Nothing changes on an
   *  empty line or one that does not parse. */
  function applyPasted() {
    pasteError = '';
    pasteNote = '';
    if (pasted.trim() === '') return;
    const parsed = parseCommandLine(pasted);
    if (!parsed.ok) {
      pasteError = parsed.error;
      return;
    }
    const applied = applyCommandLine(launch, parsed);
    launch = applied.form;
    const kept = applied.keptSecrets;
    if (kept.length === 0) pasteNote = m.skills_server_paste_applied();
    else if (kept.length === 1) {
      pasteNote = m.skills_server_paste_kept_one({ name: kept[0] });
    } else {
      pasteNote = m.skills_server_paste_kept_other({ names: kept.join(', ') });
    }
  }

  /** The server's refusal, with the slug field marked when the slug is taken. */
  function refused(error: unknown) {
    slugTaken = extractErrorCode(error) === 'mcp_local_server_slug_taken';
    formError = extractError(error);
  }

  async function save() {
    formError = '';
    slugTaken = false;
    namelessShown = true;
    const typedSlug = slug.trim();
    const typedName = name.trim();
    // An edit sends no slug. Adopting may leave it empty: the server derives it.
    if (!edited && (typedSlug !== '' || !adopt)) {
      const problem = slugProblem(typedSlug);
      if (problem) {
        formError = problem;
        return;
      }
    }
    // Adopting may leave the name empty: the server names it after the entry.
    if (!adopt && typedName === '') {
      formError = m.skills_server_name_required();
      return;
    }
    const problem = launchProblem(built);
    if (problem) {
      formError = problem;
      return;
    }
    saving = true;
    if (adopt) {
      const { data, error } = await adminApi.POST('/api/v1/admin/local-mcp-servers', {
        body: {
          from: { entry_id: adopt.entry.id, package_index: adopt.pkg.index },
          slug: typedSlug || undefined,
          name: typedName || undefined,
          launch: built,
          profiles: [...selectedProfiles].map((id) => ({ id })),
        },
      });
      saving = false;
      if (error) {
        refused(error);
        return;
      }
      toast.success(m.skills_server_added(), data?.slug ? m.skills_server_added_body({ slug: data.slug }) : undefined);
    } else if (editing) {
      // Only what changed is sent: an untouched command line is not re-validated
      // against rules its stored form predates, and a concurrent edit to
      // another field is not overwritten.
      const body: LocalServerPatch = {};
      const typedDescription = description.trim();
      if (typedName !== editing.name) body.name = typedName;
      if (typedDescription !== (editing.description ?? '')) body.description = typedDescription || null;
      if (!sameLaunch(built, editing.launch)) body.launch = built;
      if (enabled !== editing.enabled) body.enabled = enabled;
      if (Object.keys(body).length === 0) {
        saving = false;
        dirty.markClean();
        onclose();
        return;
      }
      const { error } = await adminApi.PATCH('/api/v1/admin/local-mcp-servers/{id}', {
        params: { path: { id: editing.id } },
        body,
      });
      saving = false;
      if (error) {
        formError = extractError(error);
        return;
      }
    } else {
      const { error } = await adminApi.POST('/api/v1/admin/local-mcp-servers', {
        body: {
          slug: typedSlug,
          name: typedName,
          description: description.trim() || undefined,
          launch: built,
          enabled,
          profiles: [...selectedProfiles].map((id) => ({ id })),
        },
      });
      saving = false;
      if (error) {
        refused(error);
        return;
      }
    }
    dirty.markClean();
    onsaved();
  }
</script>

{#if open}
  <Modal {open} {title} {onclose} onCloseRequest={dirty.confirmDiscard} maxWidth="max-w-2xl">
    <div class="space-y-3 text-sm" data-testid="local-server-form">
      <p class="text-xs text-(--text-secondary)">
        {m.skills_server_intro()}
      </p>

      {#if adopt}
        <p class="text-xs text-(--text-secondary)" data-testid="local-server-package">
          {m.skills_server_package()}
          <code class="font-mono text-(--text-primary)">{adopt.pkg.identifier}{adopt.pkg.version ? `@${adopt.pkg.version}` : ''}</code>
          ({adopt.pkg.registry_type}, {adopt.pkg.transport}).
        </p>
        {#if adopt.pkg.underived_message}
          <div
            class="rounded-lg border border-(--info-border) bg-(--info-bg) px-3 py-2 text-xs text-(--info-text)"
            data-testid="local-server-underived"
          >
            {adopt.pkg.underived_message}
          </div>
        {/if}
      {/if}

      <div class="grid grid-cols-2 gap-3">
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">
            Slug
            {#if adopt}<span class="text-xs text-(--text-secondary) font-normal">{m.common_optional_suffix()}</span>{/if}
          </span>
          {#if edited}
            <!-- Raw input, not <TextInput>: a muted, read-only mirror of the
                 slug — TextInput hardcodes the primary text color. -->
            <input
              data-testid="local-server-slug"
              readonly
              value={edited.slug}
              class="w-full px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm font-mono text-(--text-secondary) cursor-not-allowed"
            />
          {:else}
            <TextInput
              mono
              bind:value={slug}
              spellcheck="false"
              maxlength={31}
              placeholder={adopt ? m.skills_server_slug_derived() : 'github' /* i18n-ok: an example slug */}
              aria-invalid={slugTaken}
              data-testid="local-server-slug" />
          {/if}
          {#if slugTaken}
            <span class="mt-1 block text-xs text-(--error-text)" data-testid="local-server-slug-taken">
              {m.skills_server_slug_taken()}
            </span>
          {/if}
        </label>
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">
            {m.common_name()}
            {#if adopt}<span class="text-xs text-(--text-secondary) font-normal">{m.common_optional_suffix()}</span>{/if}
          </span>
          <TextInput
            bind:value={name}
            maxlength={100}
            placeholder={adopt ? m.skills_server_name_derived() : ''}
            data-testid="local-server-name" />
        </label>
      </div>
      <p class="text-xs text-(--text-secondary)">
        <RichText text={m.skills_server_slug_help({ prefix: `mcp__${slug.trim() || 'slug'}__…` })} />
        {#if edited}
          <span data-testid="local-server-slug-locked">
            {m.skills_server_slug_locked()}
          </span>
        {:else}
          {m.skills_server_slug_rule()}
        {/if}
      </p>

      {#if !adopt}
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">{m.common_description()} <span class="text-xs text-(--text-secondary) font-normal">{m.common_optional_suffix()}</span></span>
          <TextInput bind:value={description} />
        </label>
      {/if}

      <div class="space-y-3 rounded-lg border border-(--border) p-3">
        <div class="text-xs uppercase tracking-wide text-(--text-secondary)">{m.skills_server_command_line()}</div>
        <div class="space-y-1">
          <label class="block">
            <span class="text-sm font-medium text-(--text-primary)">
              {m.skills_server_paste()} <span class="text-xs text-(--text-secondary) font-normal">{m.common_optional_suffix()}</span>
            </span>
            <span class="mt-1 flex items-center gap-2">
              <TextInput
                mono
                bind:value={pasted}
                spellcheck="false"
                placeholder={"REGION=eu npx -y @example/server --root '/my files'" /* i18n-ok: an example command */}
                aria-invalid={pasteError !== ''}
                data-testid="local-server-paste" />
              <button
                type="button"
                class="shrink-0 rounded-lg border border-(--border) px-3 py-1.5 text-xs font-medium text-(--accent) hover:bg-(--bg-primary)"
                onclick={applyPasted}
                data-testid="local-server-paste-apply">{m.skills_server_apply()}</button>
            </span>
          </label>
          {#if pasteError}
            <FormError message={pasteError} data-testid="local-server-paste-error" />
          {:else if pasteNote}
            <p class="text-xs text-(--text-secondary)" data-testid="local-server-paste-note">{pasteNote}</p>
          {/if}
          <p class="text-xs text-(--text-secondary)">
            <RichText text={m.skills_server_paste_help()} />
          </p>
        </div>
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">{m.skills_server_command()}</span>
          <TextInput mono bind:value={launch.command} spellcheck="false" placeholder={'npx' /* i18n-ok: a command */} data-testid="local-server-command" />
          <span class="mt-1 block text-xs text-(--text-secondary)">
            <RichText text={m.skills_server_command_help()} />
          </span>
        </label>

        <div class="space-y-1.5">
          <div class="flex items-center justify-between">
            <span class="text-sm font-medium text-(--text-primary)">
              {m.skills_server_args()} <span class="text-xs text-(--text-secondary) font-normal">{m.skills_server_args_note({ max: MAX_ARGS })}</span>
            </span>
            <button
              type="button"
              class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) disabled:opacity-50"
              disabled={launch.args.length >= MAX_ARGS}
              onclick={addArg}
              data-testid="local-server-add-arg">{m.skills_server_add_arg()}</button>
          </div>
          {#each launch.args as _, i (i)}
            <div class="flex items-center gap-2" data-testid="local-server-arg">
              <TextInput mono bind:value={launch.args[i]} spellcheck="false" aria-label={m.skills_server_arg_label({ number: i + 1 })} />
              <button
                type="button"
                class="shrink-0 rounded-sm p-1 hover:bg-(--error-bg)"
                aria-label={m.skills_server_remove_arg_label({ number: i + 1 })}
                title={m.skills_server_remove_arg()}
                onclick={() => removeArg(i)}><Icon name="trash" size="sm" /></button>
            </div>
          {/each}
          <p class="text-xs text-(--text-secondary)">
            <RichText text={m.skills_server_args_help({ braces: '${VAR}', env: '{env:X}' })} />
          </p>
        </div>

        <div class="space-y-1.5">
          <div class="flex items-center justify-between">
            <span class="text-sm font-medium text-(--text-primary)">
              {m.skills_server_env()} <span class="text-xs text-(--text-secondary) font-normal">{m.skills_server_env_note({ max: MAX_ENV })}</span>
            </span>
            <button
              type="button"
              class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) disabled:opacity-50"
              disabled={launch.env.length >= MAX_ENV}
              onclick={addEnv}
              data-testid="local-server-add-env">{m.skills_server_add_env()}</button>
          </div>
          {#each launch.env as row, i (i)}
            {const locked = $derived(row.locked)}
            {const secret = $derived(row.secret)}
            {const nameless = $derived(namelessShown && row.name.trim() === '')}
            <div class="space-y-1 rounded-lg border border-(--border) p-2" data-testid="local-server-env">
              <div class="flex items-center gap-2">
                <div class="w-2/5 shrink-0">
                  <TextInput
                    mono
                    bind:value={launch.env[i].name}
                    spellcheck="false"
                    placeholder={m.skills_server_env_name()}
                    disabled={locked}
                    aria-invalid={nameless}
                    aria-label={m.skills_server_env_name_label({ number: i + 1 })} />
                </div>
                {#if secret}
                  <span class="flex min-w-0 flex-1 items-center gap-1.5 text-xs text-(--text-secondary)" data-testid="local-server-env-secret-note">
                    <Icon name="lock" size="xs" />
                    {m.skills_server_env_secret_note()}
                  </span>
                {:else if row.developerFilled}
                  <span class="min-w-0 flex-1 text-xs text-(--text-secondary)">
                    {m.skills_server_env_developer_note()}
                  </span>
                {:else}
                  <TextInput
                    mono
                    bind:value={launch.env[i].value}
                    spellcheck="false"
                    placeholder={m.skills_server_env_value()}
                    aria-label={m.skills_server_env_value_label({ number: i + 1 })} />
                {/if}
                <button
                  type="button"
                  class="shrink-0 rounded-sm p-1 hover:bg-(--error-bg)"
                  aria-label={m.skills_server_remove_env_label({ number: i + 1 })}
                  title={m.skills_server_remove_env()}
                  onclick={() => removeEnv(i)}><Icon name="trash" size="sm" /></button>
              </div>
              <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-(--text-secondary)">
                <label class="flex items-center gap-2">
                  <input
                    type="checkbox"
                    class="accent-(--accent)"
                    checked={secret || row.developerFilled}
                    disabled={secret}
                    onchange={(e) => setDeveloperFilled(i, e.currentTarget.checked)}
                    data-testid="local-server-env-developer" />
                  {m.skills_server_env_developer()}
                </label>
                <label class="flex items-center gap-2">
                  <input
                    type="checkbox"
                    class="accent-(--accent)"
                    checked={secret}
                    disabled={locked}
                    onchange={(e) => setSecret(i, e.currentTarget.checked)}
                    data-testid="local-server-env-secret" />
                  {m.skills_server_env_secret()}
                </label>
              </div>
              {#if locked}
                <p class="text-xs text-(--text-secondary)" data-testid="local-server-env-locked">
                  {m.skills_server_env_locked()}
                </p>
              {/if}
              {#if nameless}
                <p class="text-xs text-(--error-text)" data-testid="local-server-env-nameless">
                  {m.skills_server_env_nameless()}
                </p>
              {/if}
            </div>
          {/each}
          <p class="text-xs text-(--text-secondary)">
            {m.skills_server_no_secret()}
          </p>
          <p class="text-xs text-(--text-secondary)" data-testid="local-server-secret-hint">
            {m.skills_server_secret_hint()}
          </p>
        </div>
      </div>

      {#if adopt || !editing}
        <ProfileApprovalChecklist bind:selected={selectedProfiles} />
      {/if}
      {#if !adopt}
        <label class="flex items-center gap-2 text-sm text-(--text-primary)">
          <input type="checkbox" bind:checked={enabled} class="accent-(--accent)" data-testid="local-server-enabled" />
          {m.common_enabled()}
        </label>
      {/if}

      <FormError message={formError} />
    </div>

    {#snippet footer()}
      <button
        type="button"
        class="rounded-lg border border-(--border) px-3 py-2 text-sm text-(--text-secondary) hover:bg-(--bg-primary)"
        disabled={saving}
        onclick={async () => { if (await dirty.confirmDiscard()) onclose(); }}
      >
        {m.common_cancel()}
      </button>
      <button
        type="button"
        data-testid="local-server-save"
        class="btn-primary px-3"
        disabled={saving}
        onclick={save}
      >
        {adopt ? (saving ? m.skills_server_adding() : m.skills_server_add()) : editing ? m.common_save_changes() : m.skills_server_create()}
      </button>
    {/snippet}
  </Modal>
{/if}

<ConfirmDialog
  open={dirty.confirmOpen}
  title={m.common_discard_title()}
  message={m.common_discard_body()}
  confirmLabel={m.common_discard()}
  cancelLabel={m.common_keep_editing()}
  destructive
  onconfirm={dirty.acceptDiscard}
  oncancel={dirty.rejectDiscard}
/>
