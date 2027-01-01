import { describe, expect, it } from 'vitest';
import type { ConversationEvent } from '#lib/api-types.js';
import { sessionRequestsWindow } from './sessionRequests.js';

const turn = (timestamp: string | null, n = 1): ConversationEvent => ({ type: 'turn_boundary', turn: n, timestamp });
const unanswered = (timestamp: string, until?: string): ConversationEvent => ({
  type: 'unanswered_request', request_ids: ['00000000-0000-4000-8000-000000000001'], timestamp, until, error_category: 'rate_limit', turn: 1,
});

describe('sessionRequestsWindow', () => {
  it('covers what the conversation shows, half an hour around it', () => {
    expect(sessionRequestsWindow([turn('2026-01-01T10:00:00Z'), turn('2026-01-01T11:00:00Z', 2)], false)).toEqual({
      start: '2026-01-01T09:30:00.000Z', end: '2026-01-01T11:30:00.000Z',
    });
  });

  it('goes to the last of a group of requests with no answer, wherever it stands', () => {
    const events = [unanswered('2026-01-01T09:00:00Z'), turn('2026-01-01T10:00:00Z'), unanswered('2026-01-02T10:00:00Z', '2026-01-03T10:00:00Z')];
    expect(sessionRequestsWindow(events, false)).toEqual({ start: '2026-01-01T08:30:00.000Z', end: '2026-01-03T10:30:00.000Z' });
  });

  it('goes as far as those that are not shown can be', () => {
    expect(sessionRequestsWindow([turn('2026-01-10T10:00:00Z')], true)).toEqual({ start: '2026-01-03T10:00:00.000Z', end: '2026-01-17T10:00:00.000Z' });
  });

  it('states no window where no event states a time', () => {
    expect(sessionRequestsWindow([], false)).toEqual({});
    expect(sessionRequestsWindow([turn(null), turn('not a time')], true)).toEqual({});
  });
});
