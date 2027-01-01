<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** One prompt that experts share: it opens in place, and its text is a form of its
   *  own. Closed, it keeps what was typed and says that it is not saved. */
  import { tick } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { PromptSnippet } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';

  interface Props {
    snippet: PromptSnippet;
    /** Reads the prompts again. */
    onsaved: () => Promise<void>;
  }
  let { snippet, onsaved }: Props = $props();

  // svelte-ignore state_referenced_locally
  const draft = useDraft({ content: snippet.content });
  let open = $state(false);
  let saving = $state(false);
  /** Why the last save or restore was refused. */
  let refused = $state('');

  const uses = $derived(snippet.used_by.length);
  const start = $derived(snippet.content.split('\n').filter((line) => line.trim()).slice(0, 2).join(' '));

  function toggle() {
    // A text that another administrator changed since, unless one is being typed here.
    if (!open && !draft.dirty) draft.seed({ content: snippet.content });
    open = !open;
  }

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const { error } = await adminApi.PUT('/api/v1/admin/experts/prompt-snippets/{key}', { params: { path: { key: snippet.key } }, body: sent });
    saving = false;
    refused = error ? extractError(error, m.expert_prompt_save_failed()) : '';
    if (error) return;
    draft.saved(sent);
    toast.success(m.expert_prompt_saved());
    await onsaved();
  }

  async function restore() {
    if (!(await ask({ title: m.expert_prompt_restore_title(), message: m.expert_prompt_restore_body({ name: snippet.label }), confirmLabel: m.expert_prompt_restore(), destructive: true }))) return;
    saving = true;
    const { error } = await adminApi.POST('/api/v1/admin/experts/prompt-snippets/{key}/actions/restore-default', { params: { path: { key: snippet.key } } });
    refused = error ? extractError(error, m.expert_prompt_restore_failed()) : '';
    if (!error) {
      toast.success(m.expert_prompt_restored());
      await onsaved();
      await tick();
      draft.seed({ content: snippet.content });
    }
    saving = false;
  }
</script>

<ListRow testid="prompt-row" name={snippet.label} code={snippet.key} description={open ? null : start} expanded={open} ontoggle={toggle}>
  {#snippet badges()}
    {#if uses > 0}<TagBadge title={snippet.used_by.join(', ')}>{uses === 1 ? m.expert_prompt_used_one() : m.expert_prompt_used_other({ count: uses })}</TagBadge>{/if}
    {#if !snippet.is_builtin}<TagBadge color="amber" title={m.expert_prompt_edited_hint()}>{m.expert_prompt_edited()}</TagBadge>{/if}
    {#if draft.dirty && !open}<StatusChip label={m.form_unsaved()} icon="errorCircle" tone="warning" />{/if}
  {/snippet}
  {#snippet details()}
    <TextArea bind:value={draft.value.content} mono rows={8} spellcheck={false} disabled={saving} aria-label={snippet.label} />
    <FormError class="mt-3" message={refused} />
    <SaveRow {draft} {saving} onsave={save}>
      {#if !snippet.is_builtin}
        <button type="button" onclick={restore} disabled={saving} title={m.expert_prompt_restore_hint()} class="btn-secondary ml-auto">{m.expert_prompt_restore()}</button>
      {/if}
    </SaveRow>
  {/snippet}
</ListRow>
