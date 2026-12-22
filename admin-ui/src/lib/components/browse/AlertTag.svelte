<script lang="ts">
  // An alert's level, in words, on a session row; one this build does not know
  // reads as the lowest.
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    level: string;
    /** The expert area it came from. */
    axis?: string;
    /** It is a sub-agent's. */
    subAgent?: boolean;
    title?: string;
  }

  let { level, axis, subAgent = false, title }: Props = $props();

  const name = $derived(level === 'major' ? m.browse_alert_major() : level === 'minor' ? m.browse_alert_minor() : m.browse_alert_info());
  const text = $derived(subAgent ? m.browse_subagent_alert({ level: name }) : m.session_alert({ level: name }));
</script>

<span
  {title}
  class="rounded-sm px-1.5 py-0.5 text-[10px] font-medium {level === 'major' ? 'bg-(--error-bg) text-(--error)' : level === 'minor' ? 'bg-(--warning-bg) text-(--warning-text)' : 'bg-(--tag-neutral-bg) text-(--tag-neutral-text)'}"
>{text}{axis ? ` · ${axis}` : ''}</span>
