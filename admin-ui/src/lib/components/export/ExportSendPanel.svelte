<script lang="ts">
  /**
   * The sends by hand a session's export profile offers: one line per
   * destination, with what is sent there and how the last send stands. The
   * session goes as a delivery; a single request is sent in the call itself.
   */
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { LEVELS } from '#lib/exportRules.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';

  type Offer = components['schemas']['ExportOffer'];

  interface Props {
    sessionId: string;
    offers: (sessionId: string) => Promise<{ data?: components['schemas']['ExportOffers']; error?: unknown }>;
    send: (destinationId: string) => Promise<{ error?: unknown }>;
    /** What is sent, in the buttons' and messages' words. */
    what?: 'session' | 'request';
  }

  let { sessionId, offers, send, what = 'session' }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  let list = $state<Offer[] | null>(null);
  let error = $state('');
  let sending = $state<string | null>(null);

  async function load(id: string) {
    const { data, error: err } = await offers(id);
    if (id !== sessionId) return;
    if (err || !data) error = extractError(err, 'The products could not be read');
    else list = data.destinations;
  }

  $effect(() => {
    const id = sessionId;
    untrack(() => void load(id));
  });

  async function sendTo(offer: Offer) {
    sending = offer.destination_id;
    error = '';
    const { error: err } = await send(offer.destination_id);
    sending = null;
    if (err) {
      error = extractError(err, 'It could not be sent');
      return;
    }
    toast.success(what === 'session' ? `The session will reach ${offer.name} within a minute` : `${offer.name} received the request`);
    if (what === 'session') await load(sessionId);
  }

  function stands(o: Offer): string {
    if (what === 'request' || !o.state) return '';
    if (o.state === 'waiting') return o.sent_at ? `sent ${formatTimeAgo(o.sent_at)}, and waiting to be sent again` : 'waiting to be sent';
    if (o.state === 'failed') return 'the last send failed';
    return `sent ${formatTimeAgo(o.sent_at)}`;
  }
</script>

<div class="border-t border-(--border) pt-4 space-y-2" data-testid="export-send-panel">
  <h3 class="text-sm font-medium text-(--text-primary)">Send to a product</h3>
  {#if list === null && !error}
    <p class="text-xs text-(--text-secondary)">Loading…</p>
  {:else if list?.length === 0}
    <p class="text-xs text-(--text-secondary)">
      The export profile of this session's workspace offers no send by hand.
      <a href={thref(slug, '/export')} class="text-(--accent) hover:underline">Add a rule “by hand”</a> to offer one.
    </p>
  {:else}
    {#each list ?? [] as o (o.destination_id)}
      <div class="flex items-center justify-between gap-3 rounded-lg border border-(--border) px-3 py-2">
        <div class="min-w-0">
          <span class="block text-sm text-(--text-primary) truncate">{o.name}</span>
          <span class="block text-xs text-(--text-secondary)">
            {LEVELS.find((l) => l.value === o.content_level)?.label}{#if stands(o)}&nbsp;· {stands(o)}{/if}
          </span>
        </div>
        <button
          type="button"
          onclick={() => sendTo(o)}
          disabled={sending !== null}
          class="shrink-0 rounded-lg border border-(--border) px-3 py-1.5 text-xs text-(--text-primary) hover:bg-(--bg-elevated) disabled:opacity-50"
        >{sending === o.destination_id ? 'Sending…' : 'Send'}</button>
      </div>
    {/each}
  {/if}
  {#if error}
    <p class="text-xs text-(--error)" role="alert">{error}</p>
  {/if}
</div>
