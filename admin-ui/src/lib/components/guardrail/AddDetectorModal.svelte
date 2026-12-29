<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  /** The detectors that can read a text of the profile and do not yet. */
  import { page } from '$app/state';
  import { KIND_NAME, type Addable } from '#lib/guardrailPolicy.js';
  import { thref } from '#lib/tenant.js';
  import Modal from '#lib/components/Modal.svelte';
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
  {#if detectors.length === 0}
    <p class="text-sm text-(--text-secondary)">{m.guardrail_add_none()}</p>
  {:else}
    <ul class="space-y-2">
      {#each detectors as d (d.kind)}
        <li>
          <button
            type="button"
            onclick={() => onadd(d)}
            class="w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg border border-(--border) text-left text-sm text-(--text-primary) hover:border-(--accent) transition-colors"
          >
            <span class="wrap-anywhere">{d.name}</span>
            <TagBadge color={d.type === 'question' ? 'blue' : d.type === 'classifier' ? 'teal' : 'neutral'} class="text-[10px] shrink-0">{KIND_NAME[d.type]}</TagBadge>
          </button>
        </li>
      {/each}
    </ul>
  {/if}
  <p class="mt-4 text-xs text-(--text-secondary)">
    <RichText text={m.guardrail_add_note()} links={{ definitions: thref(page.params.slug ?? '', '/guardrail?tab=definitions') }} />
  </p>
</Modal>
