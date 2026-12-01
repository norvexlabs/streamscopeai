import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const upstream = vi.hoisted(() => ({
  urls: [] as string[],
  signals: [] as AbortSignal[],
  answer: null as null | ((signal: AbortSignal) => Promise<Response>),
}));
vi.mock('#lib/server/admin-fetch.js', () => ({
  adminFetch: async (url: string, init: RequestInit = {}) => {
    upstream.urls.push(url);
    const signal = init.signal ?? new AbortController().signal;
    upstream.signals.push(signal);
    if (upstream.answer) return upstream.answer(signal);
    return new Response('ok', { status: 200 });
  },
}));

import { GET } from '../../routes/api/v1/cli/[...path]/+server.js';

type CliEvent = Parameters<typeof GET>[0];

async function get(url: string, request: Request = new Request(url)): Promise<Response> {
  const event: Pick<CliEvent, 'url' | 'request'> = { url: new URL(url), request };
  const res = await GET(event as CliEvent);
  expect(res).toBeInstanceOf(Response);
  return res as Response;
}

/**
 * The UI origin relays only the public CLI surface. The path is relayed as the
 * browser sent it, still encoded: an encoded `/` inside a segment never
 * becomes a separator, so no request leaves `/api/v1/cli/` for another route.
 */
describe('CLI passthrough path', () => {
  it('relays a CLI path with its query', async () => {
    upstream.urls = [];
    await get('https://ui.test/api/v1/cli/install.sh?v=1');
    expect(new URL(upstream.urls[0]).pathname).toBe('/api/v1/cli/install.sh');
    expect(new URL(upstream.urls[0]).search).toBe('?v=1');
  });

  it('relays the bare surface root as its own path', async () => {
    upstream.urls = [];
    await get('https://ui.test/api/v1/cli');
    expect(new URL(upstream.urls[0]).pathname).toBe('/api/v1/cli/');
  });

  it('keeps an encoded segment inside the CLI surface', async () => {
    upstream.urls = [];
    await get('https://ui.test/api/v1/cli/..%2F..%2Fadmin%2Fsettings');
    expect(upstream.urls).toHaveLength(1);
    expect(new URL(upstream.urls[0]).pathname).toBe('/api/v1/cli/..%2F..%2Fadmin%2Fsettings');
  });
});

/** Rejects with the signal's reason once it aborts, as `fetch` does. */
function abortable(signal: AbortSignal): Promise<never> {
  return new Promise((_, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true });
  });
}

/**
 * Only the wait for admin-api's headers is bounded: a download streams at the
 * client's pace, however long a slow link takes, until the client hangs up.
 */
describe('CLI passthrough deadline', () => {
  // Fake timers do not drive `AbortSignal.timeout`: route it through the faked
  // `setTimeout`, so a whole-request deadline set that way (one that would cut
  // the body too) fires under these tests instead of passing unseen.
  beforeEach(() => {
    vi.spyOn(AbortSignal, 'timeout').mockImplementation((ms: number) => {
      const controller = new AbortController();
      setTimeout(() => controller.abort(new DOMException('timeout', 'TimeoutError')), ms);
      return controller.signal;
    });
  });
  afterEach(() => vi.restoreAllMocks());

  it('keeps streaming a slow body past the headers deadline', async () => {
    vi.useFakeTimers();
    try {
      upstream.signals = [];
      let push: ((chunk: string) => void) | null = null;
      let end: (() => void) | null = null;
      upstream.answer = async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              push = (chunk) => controller.enqueue(new TextEncoder().encode(chunk));
              end = () => controller.close();
            },
          }),
          { status: 200 },
        );
      const res = await get('https://ui.test/api/v1/cli/download/ssai-linux-x86_64');
      expect(res.status).toBe(200);
      const read = res.text();
      // Ten minutes at a byte every 50 s: slow, never idle past the bound.
      for (let i = 0; i < 12; i++) {
        push!('.');
        await vi.advanceTimersByTimeAsync(50_000);
      }
      expect(upstream.signals[0].aborted).toBe(false);
      push!('end');
      end!();
      expect(await read).toBe('.'.repeat(12) + 'end');
    } finally {
      upstream.answer = null;
      vi.useRealTimers();
    }
  });

  it('answers a 504 when admin-api sends no headers in time', async () => {
    vi.useFakeTimers();
    try {
      upstream.answer = abortable;
      const pending = get('https://ui.test/api/v1/cli/install.sh');
      await vi.advanceTimersByTimeAsync(29_000);
      let settled = false;
      void pending.then(() => (settled = true));
      await vi.advanceTimersByTimeAsync(0);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1_000);
      const res = await pending;
      expect(res.status).toBe(504);
      expect((await res.json()).error.code).toBe('upstream_timeout');
    } finally {
      upstream.answer = null;
      vi.useRealTimers();
    }
  });

  it('ends the relay when the client hangs up', async () => {
    upstream.signals = [];
    upstream.answer = async () => new Response(new ReadableStream<Uint8Array>(), { status: 200 });
    try {
      const client = new AbortController();
      const url = 'https://ui.test/api/v1/cli/download/ssai-linux-x86_64';
      await get(url, new Request(url, { signal: client.signal }));
      expect(upstream.signals[0].aborted).toBe(false);
      client.abort();
      expect(upstream.signals[0].aborted).toBe(true);
    } finally {
      upstream.answer = null;
    }
  });

  it('does not answer a hang-up before the headers as an API outage', async () => {
    upstream.answer = abortable;
    try {
      const client = new AbortController();
      const url = 'https://ui.test/api/v1/cli/install.sh';
      const pending = get(url, new Request(url, { signal: client.signal }));
      client.abort();
      const res = await pending;
      expect(res.status).toBe(499);
    } finally {
      upstream.answer = null;
    }
  });
});
