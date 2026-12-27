/**
 * What a decision model was asked and what it answered, read from an audit
 * row's `media_call`: the questions stand in `params.extra`, the answers in
 * `output_structured`, each as they crossed the wire; `output` says both in a
 * few lines, kept where a part was too long to keep whole.
 */

import type { DomainMediaCall } from './api-types';
import { firstTextBlock } from './mediaCall.js';

/** One possible answer, and how likely the model found it (0 to 1). */
export interface Likelihood {
  /** `yes` and `no` are the two answers of a yes/no question; anything else is
   *  the question's own word. */
  answer: { yes: boolean } | { words: string };
  probability: number;
  /** The answer the model settled on. */
  chosen: boolean;
}

interface AskedQuestion {
  id: string;
  /** The question as asked; empty when the record holds no words for it. */
  words: string;
  /** Most likely first, the levels of a score from the lowest up; empty when
   *  the model gave none. */
  likelihoods: Likelihood[];
  /** The mean of a scored question. */
  score: number | null;
  /** An answer of a form this build does not know, as it came. */
  other: string | null;
  answered: boolean;
}

export interface AskedDecision {
  text: string | null;
  questions: AskedQuestion[];
  /** What the record says in lines, when the questions or the answers were too
   *  long to keep as they came. */
  lines: string | null;
}

type Json = Record<string, unknown>;

const object = (v: unknown): Json => (v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : {});
/** A part too long for the record is a note of its size, never a question. */
const kept = (v: unknown): Json => (object(v)['truncated'] === true ? {} : object(v));
const number = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);

function read(id: string, question: unknown, answer: unknown): AskedQuestion {
  const words = object(question)['instructions'];
  const a = object(answer);
  const q: AskedQuestion = {
    id,
    words: typeof words === 'string' ? words : '',
    likelihoods: [],
    score: null,
    other: null,
    answered: answer !== undefined && answer !== null,
  };
  const yes = number(a['noul']);
  if (yes !== null) {
    q.likelihoods = [
      { answer: { yes: true }, probability: yes, chosen: yes >= 0.5 },
      { answer: { yes: false }, probability: 1 - yes, chosen: yes < 0.5 },
    ];
  } else {
    q.score = number(a['score']);
    // The words of a level: the answer's, else those the question gave it.
    const legend = { ...(object(question)['criteria'] as object | undefined), ...object(a['legend']) } as Json;
    q.likelihoods = Object.entries(object(a['probabilities'])).flatMap(([key, p]) => {
      const probability = number(p);
      if (probability === null) return [];
      const named = legend[key];
      const said = q.score !== null && typeof named === 'string' && named ? `${key} · ${named}` : key;
      return [{ answer: { words: said }, probability, chosen: a['choice'] === key }];
    });
    if (q.answered && q.score === null && q.likelihoods.length === 0) {
      q.other = typeof a['choice'] === 'string' ? a['choice'] : JSON.stringify(answer);
    }
  }
  // A score's levels stand in the order of their numbers, which an object's keys keep.
  if (q.score === null) q.likelihoods.sort((x, y) => y.probability - x.probability);
  return q;
}

/** `null` for a row that recorded nothing of the call. */
export function askedDecision(call: DomainMediaCall | null | undefined): AskedDecision | null {
  if (!call) return null;
  const asked = object(object(call.params)['extra'])['questions'];
  const said = object(call.output_structured)['answers'];
  const [questions, answers] = [kept(asked), kept(said)];
  const cut = [asked, said].some((part) => object(part)['truncated'] === true);
  // An answer to a question the record does not hold (cut for its size) still shows.
  const ids = [...new Set([...Object.keys(questions), ...Object.keys(answers)])];
  return {
    text: firstTextBlock(call.input),
    questions: ids.map((id) => read(id, questions[id], answers[id])),
    lines: cut ? firstTextBlock(call.output) : null,
  };
}
