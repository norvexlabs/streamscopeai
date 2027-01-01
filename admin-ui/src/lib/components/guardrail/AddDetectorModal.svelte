<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  /** The detectors that can read a text of the profile and do not yet. */
  import { page } from '$app/state';
  import { KIND_NAME, type Addable } from '#lib/guardrailPolicy.js';
  import { thref } from '#lib/tenant.js';
  import Modal from '#lib/components/Modal.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';

  interface Props {
    /** The text's name. */
    text: string;
    detectors: Addable[];
    onclose: () => void;
    onadd: (detector: Addable) => void;
  }
  let { text, detectors, onclose, onadd }: Props = $props();
</script>

<Modal open title={m.guardrail_add_title({ text })} maxWidth="max-w-md" autoFocus="container" {onclose}>
  <ListCard empty={detectors.length === 0} emptyTitle={m.guardrail_add_none()} label={m.detector_list_title()}>
    {#each detectors as d (d.kind)}
      <ListRow name={d.name} onopen={() => onadd(d)}>
        {#snippet badges()}<TagBadge color={d.type === 'question' ? 'blue' : d.type === 'classifier' ? 'teal' : 'neutral'}>{KIND_NAME[d.type]}</TagBadge>{/snippet}
      </ListRow>
    {/each}
  </ListCard>
  <p class="mt-4 text-xs text-(--text-secondary)">
    <RichText text={m.guardrail_add_note()} links={{ definitions: thref(page.params.slug ?? '', '/guardrail?tab=definitions') }} />
  </p>
</Modal>
