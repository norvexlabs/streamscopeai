<script lang="ts">
  // The one badge of what was found: one word. Who found it, why and where are in
  // the details (`FindingsList`). `href`: the exact spot.
  import { signalClasses, signalTitle, signalWord, type Signal } from '#lib/findings.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    signal: Signal | null | undefined;
    href?: string;
    /** It is a sub-agent's, shown on the row of its parent. */
    subAgent?: boolean;
  }

  let { signal, href, subAgent = false }: Props = $props();
</script>

{#if signal}
  {const word = $derived(subAgent ? m.finding_sub_agent({ word: signalWord(signal) }) : signalWord(signal))}
  {const classes = $derived(`inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${signalClasses(signal)}`)}
  {#if href}
    <a {href} class="relative z-10 hover:underline {classes}" title="{signalTitle(signal)} {m.finding_open_hint()}" data-testid="signal" data-level={signal.level} data-blocked={signal.blocked} onclick={(e) => e.stopPropagation()}>{word}</a>
  {:else}
    <span class={classes} title={signalTitle(signal)} data-testid="signal" data-level={signal.level} data-blocked={signal.blocked}>{word}</span>
  {/if}
{/if}
