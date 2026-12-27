import { describe, expect, it } from 'vitest';
import type { DomainMediaCall } from './api-types.js';
import { askedDecision } from './decision.js';

const call = (questions: unknown, answers: unknown, over: object = {}): DomainMediaCall =>
  ({
    endpoint: 'decision',
    model: 'decider',
    input: [{ type: 'text', text: 'the parcel is lost' }],
    output: [{ type: 'text', text: 'lost: Is it lost?\n→ yes 0.98' }],
    params: { extra: { questions } },
    output_structured: { model: 'decider', answers },
    ...over,
  }) as unknown as DomainMediaCall;

describe('askedDecision', () => {
  it('reads a yes/no answer as both answers, the likelier first', () => {
    const d = askedDecision(call({ lost: { type: 'noul', instructions: 'Is it lost?' } }, { lost: { type: 'noul', noul: 0.25 } }));
    expect(d?.text).toBe('the parcel is lost');
    expect(d?.lines).toBeNull();
    expect(d?.questions).toEqual([
      {
        id: 'lost',
        words: 'Is it lost?',
        likelihoods: [
          { answer: { yes: false }, probability: 0.75, chosen: true },
          { answer: { yes: true }, probability: 0.25, chosen: false },
        ],
        score: null,
        other: null,
        answered: true,
      },
    ]);
  });

  it('reads a choice with the one chosen, and a score with its legend', () => {
    const d = askedDecision(
      call(
        {
          tone: { instructions: 'Tone?', criteria: { calm: 'it is polite', angry: 'it shouts' } },
          harm: { instructions: 'Harm?', criteria: ['none', 'low', 'high'] },
        },
        {
          tone: { type: 'choice', choice: 'calm', probabilities: { angry: 0.2, calm: 0.8 } },
          harm: { type: 'score', score: 1.5, legend: { '2': 'serious' }, probabilities: { '1': 0.3, '2': 0.7 } },
        },
      ),
    );
    expect(d?.questions[0]?.likelihoods).toEqual([
      { answer: { words: 'calm' }, probability: 0.8, chosen: true },
      { answer: { words: 'angry' }, probability: 0.2, chosen: false },
    ]);
    expect(d?.questions[1]?.score).toBe(1.5);
    expect(d?.questions[1]?.likelihoods.map((l) => l.answer)).toEqual([{ words: '1 · low' }, { words: '2 · serious' }]);
  });

  it('keeps an answer of a form it does not know, and says which question got none', () => {
    const d = askedDecision(call({ a: { instructions: 'A?' }, b: { instructions: 'B?' } }, { a: { type: 'box', box: [1, 2] } }));
    expect(d?.questions[0]).toMatchObject({ other: '{"type":"box","box":[1,2]}', answered: true });
    expect(d?.questions[1]).toMatchObject({ other: null, likelihoods: [], answered: false });
  });

  it('shows the lines of a record whose parts were too long, and no note as a question', () => {
    const cut = { truncated: true, reason: 'oversized', bytes: 9000, cap_bytes: 8000 };
    const d = askedDecision(call(cut, { lost: { noul: 1 } }));
    expect(d?.lines).toContain('Is it lost?');
    expect(d?.questions.map((q) => q.id)).toEqual(['lost']);
    expect(askedDecision(call(cut, cut))?.questions).toEqual([]);
  });

  it('reads a call that was never answered, and a row that recorded none', () => {
    const d = askedDecision(call({ a: { instructions: 'A?' } }, undefined, { output: [], output_structured: null }));
    expect(d?.questions).toMatchObject([{ id: 'a', answered: false }]);
    expect(askedDecision(null)).toBeNull();
  });
});
