// An activity event for the unit tests: a model request, with what a case changes.
import type { ActivityEvent } from '#lib/api-types.js';

export const at = (minute: number): string => new Date(Date.UTC(2026, 11, 1, 9, minute)).toISOString();

export function event(id: string, over: Partial<ActivityEvent> = {}): ActivityEvent {
  return {
    request_id: id,
    timestamp: at(0),
    kind: 'llm',
    latency_ms: 1000,
    failed: false,
    user_id: 'u1',
    user_email: 'dana@example.com',
    key_id: 'k1',
    key_name: 'laptop',
    app_id: 'claude-code',
    session_id: 's1',
    target_id: 'gpt-x',
    target: 'gpt-x',
    requested_tools: [],
    finish_reason: 'stop',
    tokens: 10,
    cost: 0,
    badge_codes: [],
    ...over,
  };
}
