<script lang="ts">
  // The notice of a form, a dialog or a part of a page: the small sibling of
  // `Callout`, which stays the page-level banner. An error unless `severity` says
  // otherwise. Renders nothing when `message` is empty, so callers bind their
  // error state directly, without an `{#if}`. A message of several lines keeps them.
  import type { Snippet } from 'svelte';
  import Icon from '#lib/components/Icon.svelte';
  import type { IconName } from '#lib/icons.js';

  type Severity = 'error' | 'warning' | 'info' | 'success';

  interface Props {
    message?: string | null;
    /** The text with a link in it, in place of `message`. */
    children?: Snippet;
    severity?: Severity;
    /** Room around the box (`mb-4`), never its look. */
    class?: string;
    'data-testid'?: string;
  }
  let { message, children, severity = 'error', class: cls = '', 'data-testid': testid }: Props = $props();

  // The icons of `Callout`.
  const ICON: Record<Severity, IconName> = { error: 'blocked', warning: 'errorCircle', info: 'info', success: 'checkCircle' };
</script>

{#if message || children}
  <div
    class="flex items-start gap-2 rounded-lg border px-3 py-2 {cls}"
    style="background-color: var(--{severity}-bg); border-color: var(--{severity}-border)"
    role={severity === 'error' ? 'alert' : 'status'}
    aria-live="polite"
    data-testid={testid}
  >
    <div class="shrink-0 mt-px">
      <Icon name={ICON[severity]} tone={severity} size="xs" />
    </div>
    <p class="text-xs min-w-0 whitespace-pre-wrap wrap-break-word" style="color: var(--{severity}-text)">{#if children}{@render children()}{:else}{message}{/if}</p>
  </div>
{/if}
