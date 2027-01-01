// What was found in a request or a session, in words. The core decides what a
// finding is and how serious it is: nothing here adds, drops or ranks one.

import { expertTitle } from './colormaps/experts.js';
import type { components } from './generated/api-types.js';
import { FOUND } from './filter-values.js';
import { formatDecimal } from './formatters.js';
import { m } from './paraglide/messages.js';

type Schemas = components['schemas'];
/** The most serious thing found: what a badge shows. */
export type Signal = Schemas['Signal'];
export type Finding = Schemas['Finding'];
export type FindingLevel = Schemas['FindingLevel'];
export type SessionFlag = Schemas['SessionFlag'];

const LEVEL: Record<FindingLevel, () => string> = { major: m.finding_major, minor: m.finding_minor };
export const levelWord = (level: FindingLevel): string => LEVEL[level]();

type Found = (typeof FOUND)[number];
const FOUND_WORDS: Record<Found, () => string> = {
  any: m.finding_filter_any,
  major: m.finding_major,
  minor: m.finding_minor,
  blocked: m.finding_blocked,
  not_blocked: m.finding_filter_not_blocked,
};
/** A choice of the filter Found in words; both of its parts, as only a link asks. */
export const foundWords = (found: string): string => found.split(',').map((part) => FOUND_WORDS[part as Found]()).join(', ');

/** The one word of a badge. */
export function signalWord(s: Signal): string {
  return s.blocked ? m.finding_blocked() : levelWord(s.level);
}

/** The level and what was done, in full: the badge's tooltip. */
export function signalTitle(s: Signal): string {
  return s.blocked ? m.finding_title_blocked({ level: levelWord(s.level) }) : m.finding_title_observed({ level: levelWord(s.level) });
}

/** Solid where it was stopped, light where it was only recorded; red for major. */
export function signalClasses(s: Signal): string {
  if (s.level === 'major') {
    return s.blocked ? 'bg-(--error) text-(--error-fg)' : 'bg-(--error-bg) text-(--error-text)';
  }
  return s.blocked ? 'bg-(--warning) text-(--warning-fg)' : 'bg-(--warning-bg) text-(--warning-text)';
}

/** The badge of what the guardrail found on one text: the most serious of its
 *  steps, which a stop beside the same level is. A step that could not read the
 *  text is no finding, unless the text was withheld for it. */
export function signalOfSteps(steps: readonly Pick<Schemas['GuardrailStepDiff'], 'level' | 'outcome'>[]): Signal | null {
  const found = steps.filter((s) => s.outcome !== 'error').map((s): Signal => ({ level: s.level ?? 'minor', blocked: s.outcome === 'blocked' }));
  const rank = (s: Signal) => (s.level === 'major' ? 2 : 0) + (s.blocked ? 1 : 0);
  return found.reduce<Signal | null>((worst, s) => (worst && rank(worst) >= rank(s) ? worst : s), null);
}

const CATEGORY: Record<Schemas['GuardrailCategory'], () => string> = {
  prompt_injection: m.finding_prompt_injection,
  jailbreak: m.finding_jailbreak,
  pii: m.finding_pii,
  policy: m.finding_policy,
};

/** What a detector took a text for. */
export const categoryText = (category: Schemas['GuardrailCategory']): string => CATEGORY[category]();

/** What was found. */
export function whatText(f: Finding): string {
  switch (f.by) {
    case 'expert':
      // One that could not read the text found nothing in it.
      if (f.reason !== null) return f.name ? m.finding_unread_by({ name: f.name }) : m.finding_unread();
      // One that writes what it found is known by its identifier: shown as Definitions does (`expertName`).
      // One that gives a score writes nothing, and a member is not told the score: the note says which it is.
      if (f.name && f.note !== null) return expertTitle(f.name);
      return f.name ?? m.finding_by_an_expert();
    case 'admin':
      return f.name ? m.finding_flagged_by({ name: f.name }) : m.finding_flagged();
    case 'tool_policy':
      return m.finding_tool_rule();
    case 'guardrail':
      // One that could not read the text found nothing in it.
      if (f.category === null || f.reason !== null) return f.name ? m.finding_unread_by({ name: f.name }) : m.finding_unread();
      return f.name ?? CATEGORY[f.category]();
  }
}

const PLACE: Readonly<Record<string, () => string>> = {
  user_messages: m.finding_in_user_messages,
  client_tool_results: m.finding_in_tool_results,
  mcp_results: m.finding_in_mcp_results,
  web_pages: m.finding_in_web_pages,
  agent_content: m.finding_in_agent_content,
  tool_calls: m.finding_in_tool_calls,
  tool_descriptions: m.finding_in_tool_descriptions,
  session: m.finding_in_session,
};

/** Where it is, as far as the finding says: the place, then the tools. A place
 *  this build does not know is shown as it is stored. */
export function whereText(f: Finding): string {
  const place = f.place === null ? '' : Object.hasOwn(PLACE, f.place) ? PLACE[f.place]() : f.place;
  const whole = !place && f.request_id === null && f.by !== 'admin' ? m.finding_in_session() : place;
  const tools = f.tools.join(', ');
  return whole && tools ? m.text_with_names({ text: whole, names: tools }) : whole || tools;
}

/** The answer that is the problem, its score and its limit; empty where there is no
 *  score. A member is told no answer. */
export function scoreText(f: Pick<Finding, 'answer' | 'score' | 'flag_from'>): string {
  if (f.score === null) return '';
  const score = formatDecimal(f.score, 2);
  const said = f.flag_from === null ? m.finding_score({ score }) : m.finding_score_from({ score, from: formatDecimal(f.flag_from, 2) });
  return f.answer === null ? said : `${f.answer} · ${said}`;
}

/** What was found in one tool call of the answer to `request`: not what was found in
 *  its result, which carries the same id and its own shield. The call's id is unique in
 *  its turn alone. */
export function findingsOfCall(findings: readonly Finding[], request: string | null | undefined, toolUseId: string): Finding[] {
  return findings.filter((f) => f.request_id !== null && f.request_id === request && f.place === 'tool_calls' && f.tool_use_id === toolUseId);
}
