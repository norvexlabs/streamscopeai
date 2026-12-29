<script lang="ts">
  /**
   * Editor for the headers a remote MCP server expects (`server.json`
   * `remotes[].headers`). Each row is a whole-header input, a fixed value, or a
   * `{var}` template whose variables are the inputs. With `withFillers`, each
   * row also says who fills its input(s): the administrator (once, here), each
   * user (in the portal), or the calling client (on every request).
   */
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { FILLER_HELP, FILLER_NAME } from '#lib/mcp/fillers.js';
  import {
    bearerSharedRow,
    emptyHeaderRow,
    fillerAllowed,
    rowWarnings,
    type HeaderMode,
    type HeaderRow,
  } from '#lib/mcp/headerInputs.js';

  interface Props {
    rows: HeaderRow[];
    /** Show the filler of each row (an upstream); a catalog document has none. */
    withFillers: boolean;
    /** The upstream uses per-user OAuth: its token owns `Authorization`. */
    oauth?: boolean;
  }

  let { rows = $bindable(), withFillers, oauth = false }: Props = $props();


  function addRow() {
    rows.push(emptyHeaderRow());
  }

  function addBearerPreset() {
    const existing = rows.findIndex((r) => r.name.trim().toLowerCase() === 'authorization');
    if (existing >= 0) rows[existing] = bearerSharedRow();
    else rows.push(bearerSharedRow());
  }

  function removeRow(i: number) {
    rows.splice(i, 1);
  }

  function setMode(row: HeaderRow, mode: HeaderMode) {
    row.mode = mode;
    if (!fillerAllowed(mode, row.filler)) row.filler = 'admin';
    if (mode === 'template' && row.variables.length === 0) {
      row.variables.push({ name: '', description: '', isSecret: false, isRequired: false, placeholder: '', choices: '' });
    }
  }

  const authorizationDeclared = $derived(rows.some((r) => r.name.trim().toLowerCase() === 'authorization'));
  const clientHeaders = $derived(
    withFillers ? rows.filter((r) => r.mode === 'input' && r.filler === 'client' && r.name.trim() !== '') : [],
  );
  const clientAuthorization = $derived(clientHeaders.some((r) => r.name.trim().toLowerCase() === 'authorization'));
</script>

<div class="space-y-3" data-testid="headers-editor">
  <div class="flex items-center justify-between gap-2">
    <span class="text-sm font-medium text-(--text-primary)">{m.common_headers()}</span>
    <div class="flex items-center gap-2">
      <button
        type="button"
        data-testid="preset-bearer-shared"
        class="px-2.5 py-1 text-xs border border-(--border) rounded-lg text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors disabled:opacity-50"
        disabled={oauth}
        title={oauth ? m.mcp_headers_oauth_owns() : m.mcp_headers_bearer_title()}
        onclick={addBearerPreset}>{m.mcp_headers_bearer()}</button>
      <button
        type="button"
        data-testid="add-header"
        class="inline-flex items-center gap-1 px-2.5 py-1 text-xs border border-(--border) rounded-lg text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
        onclick={addRow}><Icon name="plus" size="xs" tone="neutral" />{m.mcp_headers_add()}</button>
    </div>
  </div>

  {#if rows.length === 0}
    <p class="text-xs text-(--text-secondary)" data-testid="no-headers">
      {m.mcp_headers_none()}
    </p>
  {/if}

  {#each rows as row, i (i)}
    {const warnings = $derived(rowWarnings(row))}
    <div class="border border-(--border) rounded-lg p-3 space-y-2 bg-(--bg-primary)" data-testid="header-row" data-header-name={row.name}>
      <div class="grid grid-cols-12 gap-2 items-end">
        <label class="col-span-5 block">
          <span class="text-xs text-(--text-secondary)">{m.mcp_headers_name()}</span>
          <TextInput mono bind:value={row.name} placeholder={'X-Api-Key' /* i18n-ok: a header name */} data-testid="header-name" />
        </label>
        <label class="col-span-6 block">
          <span class="text-xs text-(--text-secondary)">{m.mcp_headers_value()}</span>
          <SelectInput
            value={row.mode}
            onchange={(e) => setMode(row, e.currentTarget.value === 'fixed' ? 'fixed' : e.currentTarget.value === 'template' ? 'template' : 'input')}
            data-testid="header-mode">
            <option value="input">{m.mcp_headers_mode_input()}</option>
            <option value="template">{m.mcp_headers_mode_template({ variables: '{variables}' })}</option>
            <option value="fixed">{m.mcp_headers_mode_fixed()}</option>
          </SelectInput>
        </label>
        <div class="col-span-1 flex justify-end">
          <button
            type="button"
            data-testid="remove-header"
            aria-label={m.mcp_headers_remove()}
            title={m.mcp_headers_remove()}
            class="p-1.5 rounded-sm text-(--text-secondary) hover:text-(--error) hover:bg-(--error-bg) transition-colors"
            onclick={() => removeRow(i)}><Icon name="trash" size="sm" tone="neutral" /></button>
        </div>
      </div>

      {#if row.mode !== 'input'}
        <label class="block">
          <span class="text-xs text-(--text-secondary)">{row.mode === 'fixed' ? m.mcp_headers_fixed() : m.mcp_headers_template()}</span>
          <TextInput
            mono
            bind:value={row.value}
            placeholder={row.mode === 'fixed' ? m.mcp_headers_fixed_placeholder() : 'Bearer {token}'}
            data-testid="header-value" />
        </label>
      {/if}

      {#if row.mode !== 'fixed'}
        <div class="grid grid-cols-2 gap-2">
          <label class="block">
            <span class="text-xs text-(--text-secondary)">{m.common_description()}</span>
            <TextInput bind:value={row.description} data-testid="header-description" />
          </label>
          {#if row.mode === 'input'}
            <label class="block">
              <span class="text-xs text-(--text-secondary)">{m.mcp_headers_placeholder()}</span>
              <TextInput bind:value={row.placeholder} />
            </label>
          {/if}
        </div>
        <div class="flex flex-wrap items-center gap-4">
          <label class="flex items-center gap-1.5 text-xs text-(--text-primary)">
            <input type="checkbox" class="accent-(--accent)" bind:checked={row.isSecret} data-testid="header-secret" />
            {m.mcp_headers_secret()}
          </label>
          <label class="flex items-center gap-1.5 text-xs text-(--text-primary)">
            <input type="checkbox" class="accent-(--accent)" bind:checked={row.isRequired} data-testid="header-required" />
            {m.common_required()}
          </label>
          {#if row.mode === 'input'}
            <label class="flex items-center gap-1.5 text-xs text-(--text-secondary) flex-1 min-w-48">
              {m.mcp_headers_choices()}
              <TextInput bind:value={row.choices} placeholder={m.mcp_headers_choices_placeholder()} />
            </label>
          {/if}
        </div>
      {/if}

      {#if row.mode === 'template'}
        <div class="space-y-2 pl-3 border-l-2 border-(--border)">
          <span class="text-xs text-(--text-secondary)">{m.mcp_headers_variables()}</span>
          {#each row.variables as v, vi (vi)}
            <div class="grid grid-cols-12 gap-2 items-center" data-testid="variable-row">
              <div class="col-span-3"><TextInput mono bind:value={v.name} placeholder="token" data-testid="variable-name" /></div>
              <div class="col-span-5"><TextInput bind:value={v.description} placeholder={m.mcp_headers_variable_description()} /></div>
              <label class="col-span-2 flex items-center gap-1 text-xs text-(--text-primary)">
                <input type="checkbox" class="accent-(--accent)" bind:checked={v.isSecret} />{m.mcp_headers_secret()}
              </label>
              <label class="col-span-1 flex items-center gap-1 text-xs text-(--text-primary)">
                <input type="checkbox" class="accent-(--accent)" bind:checked={v.isRequired} />{m.mcp_headers_required_short()}
              </label>
              <button
                type="button"
                aria-label={m.skills_server_remove_env()}
                class="col-span-1 p-1 rounded-sm text-(--text-secondary) hover:text-(--error)"
                onclick={() => row.variables.splice(vi, 1)}><Icon name="close" size="xs" tone="neutral" /></button>
            </div>
          {/each}
          <button
            type="button"
            data-testid="add-variable"
            class="text-xs text-(--accent) hover:text-(--accent-hover)"
            onclick={() => row.variables.push({ name: '', description: '', isSecret: false, isRequired: false, placeholder: '', choices: '' })}>{m.mcp_headers_add_variable()}</button>
        </div>
      {/if}

      {#if withFillers && row.mode !== 'fixed'}
        <label class="block">
          <span class="text-xs text-(--text-secondary)">{m.mcp_headers_filled_by()}</span>
          <SelectInput bind:value={row.filler} data-testid="header-filler">
            <option value="admin">{FILLER_NAME.admin}</option>
            <option value="user">{FILLER_NAME.user}</option>
            {#if row.mode === 'input'}
              <option value="client">{FILLER_NAME.client}</option>
            {/if}
          </SelectInput>
          <span class="block text-xs text-(--text-secondary) mt-1" data-testid="filler-help">{FILLER_HELP[row.filler]}</span>
        </label>
      {/if}

      {#each warnings as w}
        <p class="text-xs text-(--warning-text)">{w}</p>
      {/each}
    </div>
  {/each}

  {#if oauth && authorizationDeclared}
    <div data-testid="oauth-authorization-conflict" class="rounded-sm border border-(--warning-border) bg-(--warning-bg) p-2 text-xs text-(--warning-text)">
      {m.mcp_headers_oauth_remove()}
    </div>
  {/if}

  {#if clientHeaders.length > 0}
    <div data-testid="client-header-note" class="rounded-sm border border-(--info-border) bg-(--info-bg) p-2 text-xs text-(--text-secondary) space-y-1">
      <p>
        <RichText text={m.mcp_headers_client_sends({ headers: clientHeaders.map((r) => `\`${r.name.trim()}\``).join(', ') })} codeClass="font-mono text-(--text-primary)" />
      </p>
      {#if clientAuthorization}
        <p>
          <RichText text={m.mcp_headers_client_authorization()} />
        </p>
      {:else}
        <p><RichText text={m.mcp_headers_client_connects()} /></p>
      {/if}
    </div>
  {/if}
</div>
