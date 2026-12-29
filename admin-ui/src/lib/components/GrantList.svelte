<!--
  What a workspace is granted of one kind (LLM providers, MCP servers, A2A
  agents): the granted entries with a Remove each, and "+ Add" over the
  candidates through the shared `EntityPicker`. The caller decides what is a
  candidate (never what is already granted, never what cannot be granted) and
  says in `unavailableNote` what it left out and why. `confirmRemove` returns
  the question to ask before a removal, or null to remove at once. With
  `choices`, each granted entry has a select over them.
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
  }
</script>

<script lang="ts">
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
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
  } = $props();

  let picked = $state<PickerItem | null>(null);
  // Bumped after every grant change: the picker remounts with an empty query,
  // so it never offers what was just granted, and offers what was just removed.
  let pickerGen = $state(0);
  let busy = $state(false);
  let pendingRemove = $state<{ entry: GrantEntry; message: string } | null>(null);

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

  // Bumped after a refused choice: the selects remount on what is still true.
  let choiceGen = $state(0);

  async function choose(entry: GrantEntry, choice: string) {
    busy = true;
    try {
      if (!(await onchoose?.(entry.id, choice))) choiceGen += 1;
    } finally {
      busy = false;
    }
  }

  async function remove(entry: GrantEntry) {
    const message = confirmRemove?.(entry) ?? null;
    if (message) {
      pendingRemove = { entry, message };
      return;
    }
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
  {#if granted.length === 0}
    <EmptyState compact title={emptyTitle} body={emptyText} />
  {:else}
    {#if choicesHelp}<p class="text-xs text-(--text-secondary) max-w-2xl">{choicesHelp}</p>{/if}
    <ul class="card divide-y divide-(--border)">
      {#each granted as entry (entry.id)}
        <li class="flex items-center justify-between gap-3 px-4 py-2.5" data-testid="grant-row">
          <div class="min-w-0">
          <div class="flex items-center gap-2">
            <span class="text-sm text-(--text-primary) truncate">{entry.label}</span>
            {#if entry.sublabel}<span class="text-xs text-(--text-secondary) truncate">{entry.sublabel}</span>{/if}
            {#if entry.byok}<ByokBadge title={m.grant_byok_hint()} />{/if}
            {#if entry.off}
              <span
                class="px-1.5 py-0.5 rounded-sm text-xs font-medium bg-(--text-secondary)/15 text-(--text-secondary)"
                title={m.grant_server_off_hint()}
              >{m.common_off()}</span>
            {/if}
          </div>
          {#if entry.warning}<p class="mt-0.5 text-xs text-(--warning)">{entry.warning}</p>{/if}
          </div>
          <div class="flex items-center gap-3 shrink-0">
            {#if choices.length > 0}
              {#key choiceGen}
                <SelectInput
                  aria-label={m.text_with_names({ text: choicesLabel, names: entry.label })}
                  value={entry.choice}
                  disabled={busy}
                  fluid={false}
                  onchange={(e) => choose(entry, e.currentTarget.value)}
                >
                  {#each choices as c (c.value)}<option value={c.value}>{c.label}</option>{/each}
                </SelectInput>
              {/key}
            {/if}
            <button
              onclick={() => remove(entry)}
              disabled={busy}
              class="text-xs text-(--error) hover:underline font-medium disabled:opacity-50"
            >{m.common_remove()}</button>
          </div>
        </li>
      {/each}
    </ul>
  {/if}
  <div class="flex flex-col sm:flex-row gap-2 sm:items-start max-w-2xl">
    <div class="flex-1">
      {#key pickerGen}
        <EntityPicker label={addPlaceholder.replace(/(\.\.\.|…)$/, '')} {search} bind:value={picked} placeholder={addPlaceholder} emptyText={m.grant_none_left()} disabled={busy} />
      {/key}
    </div>
    <button
      onclick={add}
      disabled={!picked || busy}
      class="px-4 py-2 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50"
    >+ {m.common_add()}</button>
  </div>
  {#if unavailableNote}
    <p class="text-xs text-(--text-secondary)">{unavailableNote}</p>
  {/if}
</section>

<ConfirmDialog
  open={pendingRemove !== null}
  title={m.grant_remove_title()}
  message={pendingRemove?.message ?? ''}
  confirmLabel={m.common_remove()}
  destructive
  onconfirm={() => {
    const id = pendingRemove?.entry.id;
    pendingRemove = null;
    if (id) void runRemove(id);
  }}
  oncancel={() => (pendingRemove = null)}
/>
