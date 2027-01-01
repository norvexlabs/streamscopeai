<script lang="ts" module>
  /** What a model can do, by the end of its field's name (`supports_…`, `resolved_supports_…`). */
  export type Capability =
    | 'vision'
    | 'function_calling'
    | 'reasoning'
    | 'caching'
    | 'audio_input'
    | 'audio_output'
    | 'video_input'
    | 'pdf_input'
    | 'response_schema'
    | 'system_messages';
</script>

<script lang="ts">
  // What a model can do, as labels. System messages are the rule: only their absence is said.
  import { m } from '#lib/paraglide/messages.js';
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';

  interface Props {
    /** Whether the model has it; `null` = not known, which says nothing. */
    has: (capability: Capability) => boolean | null | undefined;
  }
  let { has }: Props = $props();

  const LABELS: { key: Exclude<Capability, 'system_messages'>; label: () => string; color: TagColor }[] = [
    { key: 'vision', label: () => m.llm_cap_vision(), color: 'teal' },
    { key: 'function_calling', label: () => m.llm_cap_tools(), color: 'amber' },
    { key: 'reasoning', label: () => m.llm_cap_reasoning(), color: 'violet' },
    { key: 'caching', label: () => m.llm_cap_cache(), color: 'blue' },
    { key: 'audio_input', label: () => m.llm_cap_audio_in(), color: 'cyan' },
    { key: 'audio_output', label: () => m.llm_cap_audio_out(), color: 'cyan' },
    { key: 'video_input', label: () => m.llm_type_video(), color: 'pink' },
    { key: 'pdf_input', label: () => m.llm_cap_pdf(), color: 'orange' },
    { key: 'response_schema', label: () => m.llm_cap_schema(), color: 'teal' },
  ];
</script>

{#each LABELS as { key, label, color } (key)}
  {#if has(key)}<TagBadge {color}>{label()}</TagBadge>{/if}
{/each}
{#if has('system_messages') === false}<TagBadge color="rose">{m.llm_cap_no_system()}</TagBadge>{/if}
