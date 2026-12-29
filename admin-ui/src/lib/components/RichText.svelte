<script lang="ts">
  import { richParts } from '#lib/richText.js';

  // One message with code, strong text or links inside its sentence: the marks
  // are in lib/richText.ts. `links` gives the address of each link by its name.
  let {
    text,
    links = {},
    codeClass = 'font-mono',
    strongClass = '',
    linkClass = 'text-(--accent) hover:underline',
    external = false,
  }: {
    text: string;
    links?: Record<string, string>;
    codeClass?: string;
    strongClass?: string;
    linkClass?: string;
    /** The links leave the console: a new tab. */
    external?: boolean;
  } = $props();
</script>

{#each richParts(text, links) as part, i (i)}{#if part.kind === 'code'}<code class={codeClass}>{part.text}</code>{:else if part.kind === 'strong'}<strong class={strongClass}>{part.text}</strong>{:else if part.kind === 'link'}<a href={part.href} class={linkClass} target={external ? '_blank' : undefined} rel={external ? 'noopener noreferrer' : undefined}>{part.text}</a>{:else}{part.text}{/if}{/each}
