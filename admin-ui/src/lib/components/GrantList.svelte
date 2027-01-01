<!--
  What a workspace is granted of one kind (LLM providers, MCP servers, A2A
  agents): the granted entries with a Remove each, and "+ Add" over the
  candidates through the shared `EntityPicker`. The caller decides what is a
  candidate (never what is already granted, never what cannot be granted) and
  says in `unavailableNote` what it left out and why. `confirmRemove` returns
  the question to ask before a removal, or null to remove at once. With
  `choices`, each granted entry has a select over them; with `oneveryone`, a switch
  that sets it up for everyone.
-->
<script lang="ts" module>
  export interface GrantEntry {
    id: string;
    label: string;
    sublabel?: string;
    /** A BYOK pass-through. */
    byok?: boolean;
    /** Granted but reaching nothing: its server is off. */
    off?: boolean;
    /** Why a granted entry does not work yet, shown under it. */
    warning?: string;
    /** The selected one of the list's `choices`. */
    choice?: string;
    /** With `oneveryone`: set up in everyone's tools, unasked. */
    everyone?: boolean;
  }
</script>

<script lang="ts">
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import { ask } from '#lib/ask.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let {
    title,
    granted,
    candidates,
    unavailableNote = '',
    emptyTitle,
    emptyText,
    addPlaceholder,
    testid,
    onadd,
    onremove,
    confirmRemove,
    choices = [],
    choicesLabel = '',
    choicesHelp = '',
    onchoose,
    oneveryone,
  }: {
    title: string;
    granted: GrantEntry[];
    candidates: GrantEntry[];
    unavailableNote?: string;
    emptyTitle: string;
    emptyText: string;
    addPlaceholder: string;
    testid: string;
    /** Resolves `true` once the grant changed; on `false` the pick is kept. */
    onadd: (id: string) => Promise<boolean>;
    onremove: (id: string) => Promise<boolean>;
    confirmRemove?: (entry: GrantEntry) => string | null;
    choices?: { value: string; label: string }[];
    /** What the select sets, for assistive technology. */
    choicesLabel?: string;
    /** What the choices mean, shown over the list. */
    choicesHelp?: string;
    onchoose?: (id: string, choice: string) => Promise<boolean>;
    oneveryone?: (id: string, next: boolean) => Promise<boolean>;
  } = $props();

  let picked = $state<PickerItem | null>(null);
  // Bumped after every grant change: the picker remounts with an empty query,
  // so it never offers what was just granted, and offers what was just removed.
  let pickerGen = $state(0);
  let busy = $state(false);

  function search(query: string): Promise<PickerItem[]> {
    const q = query.trim().toLowerCase();
    return Promise.resolve(
      candidates
        .filter((c) => !q || c.label.toLowerCase().includes(q) || (c.sublabel ?? '').toLowerCase().includes(q))
        .map((c) => ({ id: c.id, label: c.label, sublabel: c.sublabel })),
    );
  }

  async function add() {
    if (!picked) return;
    busy = true;
    try {
      if (await onadd(picked.id)) {
        picked = null;
        pickerGen += 1;
      }
    } finally {
      busy = false;
    }
  }

  async function remove(entry: GrantEntry) {
    const message = confirmRemove?.(entry) ?? null;
    if (message && !(await ask({ title: m.grant_remove_title(), message, confirmLabel: m.common_remove(), destructive: true }))) return;
    await runRemove(entry.id);
  }

  async function runRemove(id: string) {
    busy = true;
    try {
      if (await onremove(id)) pickerGen += 1;
    } finally {
      busy = false;
    }
  }
</script>

<section class="space-y-3" data-testid={testid}>
  <h3 class="text-sm font-semibold text-(--text-primary)">
    {title}
    <span class="ml-1 text-xs font-normal text-(--text-secondary)">{granted.length}</span>
  </h3>
  {#if choicesHelp && granted.length > 0}<p class="text-xs text-(--text-secondary) max-w-2xl">{choicesHelp}</p>{/if}
  <ListCard label={title} empty={granted.length === 0} {emptyTitle} emptyBody={emptyText}>
    {#each granted as entry (entry.id)}
      <ListRow testid="grant-row" name={entry.label} code={entry.sublabel}>
        {#snippet badges()}
          {#if entry.byok}<ByokBadge title={m.grant_byok_hint()} />{/if}
          {#if entry.off}<TagBadge title={m.grant_server_off_hint()}>{m.common_off()}</TagBadge>{/if}
        {/snippet}
        {#snippet about()}{#if entry.warning}<p class="mt-0.5 text-xs text-(--warning-text)">{entry.warning}</p>{/if}{/snippet}
        {#snippet actions()}
          {#if oneveryone}
            <span class="flex items-center gap-2 text-xs text-(--text-secondary)" title={m.ws_mcp_everyone_help()}>
              {m.skills_installed()}
              <Switch
                label={m.text_with_names({ text: m.skills_installed(), names: entry.label })}
                size="sm"
                checked={entry.everyone ?? false}
                disabled={busy}
                save={(next) => oneveryone(entry.id, next)}
              />
            </span>
          {/if}
          {#if choices.length > 0}
            <SelectInput
              aria-label={m.text_with_names({ text: choicesLabel, names: entry.label })}
              value={entry.choice}
              disabled={busy}
              fluid={false}
              save={(choice) => onchoose?.(entry.id, choice) ?? Promise.resolve(false)}
            >
              {#each choices as c (c.value)}<option value={c.value}>{c.label}</option>{/each}
            </SelectInput>
          {/if}
          <button type="button" onclick={() => remove(entry)} disabled={busy} class="text-xs text-(--error-text) hover:underline disabled:opacity-50">{m.common_remove()}</button>
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
  <div class="flex flex-col sm:flex-row gap-2 sm:items-start max-w-2xl">
    <div class="flex-1">
      {#key pickerGen}
        <EntityPicker label={addPlaceholder.replace(/(\.\.\.|…)$/, '')} {search} bind:value={picked} placeholder={addPlaceholder} emptyText={m.grant_none_left()} disabled={busy} />
      {/key}
    </div>
    <button
      onclick={add}
      disabled={!picked || busy}
      class="btn-primary"
    >+ {m.common_add()}</button>
  </div>
  {#if unavailableNote}
    <p class="text-xs text-(--text-secondary)">{unavailableNote}</p>
  {/if}
</section>
