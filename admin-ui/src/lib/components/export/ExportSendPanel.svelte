<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /**
   * The sends by hand a session's export profile offers: one line per
   * destination, with what is sent there and how the last send stands. The
   * session goes as a delivery, followed until the product took it or it failed;
   * a single request is sent in the call itself.
   */
  import RichText from '#lib/components/RichText.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { SvelteMap } from 'svelte/reactivity';
  import { onDestroy, untrack } from 'svelte';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { extractError } from '#lib/api-helpers.js';
  import { LEVELS } from '#lib/exportRules.js';
  import { LOOK_AGAIN_MS, lookAgain, sendStatus, type Click, type SendStatus } from '#lib/exportSend.js';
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
  /** The sends asked for here, by product. */
  const clicks = new SvelteMap<string, Click>();
  /** How the send of a single request ended, by product. */
  const ended = new SvelteMap<string, SendStatus>();
  let now = $state(Date.now());
  let timer: ReturnType<typeof setTimeout> | undefined;
  let closed = false;

  async function load(id: string) {
    const { data, error: err } = await offers(id);
    if (closed || id !== sessionId) return;
    // A read that fails while a send is followed is only tried again.
    if (data) {
      list = data.destinations;
      error = '';
    } else if (!list) error = extractError(err);
    now = Date.now();
    clearTimeout(timer);
    if (lookAgain(list ?? [], clicks, now)) timer = setTimeout(() => void load(id), LOOK_AGAIN_MS);
  }

  $effect(() => {
    const id = sessionId;
    untrack(() => {
      list = null;
      error = '';
      clicks.clear();
      ended.clear();
      void load(id);
    });
  });
  onDestroy(() => {
    closed = true;
    clearTimeout(timer);
  });

  async function sendTo(offer: Offer) {
    const id = sessionId;
    sending = offer.destination_id;
    ended.delete(offer.destination_id);
    const { error: err } = await send(offer.destination_id);
    sending = null;
    if (closed || id !== sessionId) return;
    if (err) {
      ended.set(offer.destination_id, { tone: 'bad', text: extractError(err, m.export_send_failed()) });
    } else if (what === 'request') {
      ended.set(offer.destination_id, { tone: 'good', text: m.export_received({ name: offer.name }) });
    } else {
      clicks.set(offer.destination_id, { at: Date.now(), sentBefore: offer.sent_at ?? null });
      await load(id);
    }
  }

  const status = (o: Offer): SendStatus | null =>
    ended.get(o.destination_id) ?? (what === 'session' ? sendStatus(o, clicks.get(o.destination_id), now) : null);

  const COLOUR: Record<SendStatus['tone'], string> = {
    plain: 'text-(--text-secondary)',
    busy: 'text-(--info-text)',
    good: 'text-(--success)',
    bad: 'text-(--error)',
  };
</script>

<div class="border-t border-(--border) pt-4 space-y-2" data-testid="export-send-panel">
  <h3 class="text-sm font-medium text-(--text-primary)">{m.export_send_title()}</h3>
  {#if error}
    <ReadFailure title={m.export_products_unread()} {error} onretry={() => { error = ''; void load(sessionId); }} />
  {:else if list === null}
    <Skeleton variant="row" count={1} />
  {:else if list.length === 0}
    <p class="text-xs text-(--text-secondary)">
      <RichText text={m.export_no_manual()} links={{ export: thref(slug, '/export') }} />
    </p>
  {:else}
    <ul class="divide-y divide-(--border) rounded-lg border border-(--border)">
    {#each list as o (o.destination_id)}
      {const s = $derived(status(o))}
      <li class="flex items-center justify-between gap-3 px-3 py-2">
        <div class="min-w-0">
          <span class="block text-sm text-(--text-primary) truncate">{o.name}</span>
          <span class="block text-xs text-(--text-secondary)">
            {LEVELS.find((l) => l.value === o.content_level)?.label}
          </span>
          <span class="block text-xs {COLOUR[s?.tone ?? 'plain']}" role="status" data-testid="export-send-status">
            {#if s}
              {s.text}{#if s.follow}. <a href={thref(slug, '/export?tab=deliveries')} class="text-(--accent) hover:underline">{m.export_see_deliveries()}</a>{/if}
            {/if}
          </span>
        </div>
        <button
          type="button"
          onclick={() => sendTo(o)}
          disabled={sending !== null}
          class="btn-secondary shrink-0"
        >{sending === o.destination_id ? m.export_sending() : m.export_send()}</button>
      </li>
    {/each}
    </ul>
  {/if}
</div>
