import { describe, expect, it } from 'vitest';
import { eventMetadata, type ConversationEvent } from './api-types';

describe('eventMetadata', () => {
  const metadata = { request_id: 'r', error_category: 'policy' };
  it('reads it from the turn itself when the turn has no answer', () => {
    expect(eventMetadata({ type: 'turn_boundary', turn: 0, metadata } as unknown as ConversationEvent)).toBe(metadata);
    expect(eventMetadata({ type: 'message', role: 'assistant', metadata } as unknown as ConversationEvent)).toBe(metadata);
  });
  it('is null where the event carries none', () => {
    expect(eventMetadata({ type: 'turn_boundary', turn: 0 } as ConversationEvent)).toBeNull();
    expect(eventMetadata({ type: 'context_reset' } as unknown as ConversationEvent)).toBeNull();
  });
});
