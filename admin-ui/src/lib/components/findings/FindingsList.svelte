<script lang="ts">
  // What was found, one line each, in the order the core gives: the most serious
  // first. A line leads to the exact spot.
  import { scoreText, whatText, whereText, type Finding } from '#lib/findings.js';
  import { formatDateTime } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
  import type { Snippet } from 'svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import SignalBadge from './SignalBadge.svelte';

  interface Props {
    findings: readonly Finding[];
    /** Why the list could not be read; empty once it was. */
    failed?: string;
    onretry?: () => void;
    /** Something was found, and the requests it was in are no longer kept. */
    gone?: boolean;
    /** More were found than are listed. */
    more?: boolean;
    /** Shows the spot on this page; `false` when it is not on it. */
    ongo?: (f: Finding) => boolean;
    /** Where the spot is otherwise. */
    hrefOf?: (f: Finding) => string | null;
    /** More about the same request, in the same box. */
    footer?: Snippet;
    class?: string;
  }

  let { findings, failed = '', onretry = () => {}, gone = false, more = false, ongo, hrefOf, footer, class: cls = '' }: Props = $props();

  const SHOWN = 5;
  let all = $state(false);
  const shown = $derived(all ? findings : findings.slice(0, SHOWN));

  /** To the spot on this page, else to the page that holds it. */
  function go(f: Finding) {
    if (ongo?.(f)) return;
    const href = hrefOf?.(f);
    if (href) location.assign(href);
  }
</script>

{#if failed}
  <div class={cls}><ReadFailure title={m.finding_list_failed()} error={failed} {onretry} /></div>
{:else if findings.length > 0}
  <section class="card {cls}" aria-label={m.finding_list_title()} data-testid="findings">
    <h2 class="px-4 pt-3 text-sm font-semibold text-(--text-primary)">{m.finding_list_title()}</h2>
    <ul class="divide-y divide-(--border)">
      {#each shown as f, at (at)}
        {const where = $derived(whereText(f))}
        {const detail = $derived([scoreText(f), f.times > 1 ? m.finding_times({ count: f.times }) : '', f.at ? formatDateTime(f.at) : ''].filter(Boolean).join(' · '))}
        {const href = $derived(ongo ? null : hrefOf?.(f))}
        <li class="flex flex-wrap items-start gap-x-3 gap-y-1 px-4 py-2.5 sm:flex-nowrap" data-testid="finding">
          <span class="flex w-16 shrink-0 pt-0.5"><SignalBadge signal={f} /></span>
          <div class="min-w-0 flex-1 basis-48">
            <p class="text-sm text-(--text-primary) wrap-anywhere">
              {whatText(f)}{#if where}<span class="text-(--text-secondary)">{' · '}{where}</span>{/if}
            </p>
            {#if f.note}<p class="mt-0.5 text-xs text-(--text-primary) whitespace-pre-line wrap-anywhere">{f.note}</p>{/if}
            {#if detail}<p class="mt-0.5 text-xs text-(--text-secondary)">{detail}</p>{/if}
          </div>
          <span class="shrink-0 pt-0.5 text-xs">
            {#if href}
              <a {href} data-sveltekit-reload class="text-(--accent) hover:underline">{m.finding_open_request()}</a>
            {:else if ongo && f.request_id}
              <button type="button" class="text-(--accent) hover:underline" onclick={() => go(f)}>{m.finding_go_to()}</button>
            {/if}
          </span>
        </li>
      {/each}
    </ul>
    {#if findings.length > SHOWN && !all}
      <button type="button" class="w-full border-t border-(--border) px-4 py-2 text-left text-xs text-(--accent) hover:underline" onclick={() => (all = true)}>
        {m.finding_show_all({ count: more ? `${findings.length}+` : findings.length })}
      </button>
    {:else if more}
      <p class="border-t border-(--border) px-4 py-2 text-xs text-(--text-secondary)">{m.finding_more({ count: findings.length })}</p>
    {/if}
    {@render footer?.()}
  </section>
{:else if gone}
  <p class="text-xs text-(--text-secondary) {cls}" data-testid="findings-gone">{m.finding_gone()}</p>
{/if}
