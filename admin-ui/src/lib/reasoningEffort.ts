// The reasoning efforts a preset's picker offers: the values the Chat
// Completions API reference lists for `reasoning_effort` (`max` included),
// which the Responses `reasoning.effort` shares. Not every model takes every
// value; the reference leaves that to each model.
// A value outside this list is not dropped: the preset form leaves it in the
// Advanced editor, written as the administrator wrote it.
export const REASONING_EFFORTS = ['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'] as const;

export type ReasoningEffort = (typeof REASONING_EFFORTS)[number];

/** Whether `v` is an effort the picker lists — exactly, case included. */
export function isReasoningEffort(v: unknown): v is ReasoningEffort {
  return typeof v === 'string' && (REASONING_EFFORTS as readonly string[]).includes(v);
}
