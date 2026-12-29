import type { components } from './generated/api-types';
import { m } from '#lib/paraglide/messages.js';

export type Requirement = components['schemas']['SandboxRequirement'];

/** What each mode does, in the words the console shows under the choice. */
export const REQUIREMENTS: { value: Requirement; readonly label: string; readonly explained: string }[] = [
  {
    value: 'off',
    get label() { return m.common_off(); },
    get explained() { return m.sandbox_req_off_explained(); },
  },
  {
    value: 'observe',
    get label() { return m.sandbox_req_observe(); },
    get explained() { return m.sandbox_req_observe_explained(); },
  },
  {
    value: 'enforce',
    get label() { return m.sandbox_req_enforce(); },
    get explained() { return m.sandbox_req_enforce_explained(); },
  },
];

/** The hours a select offers, with the stored value when it is none of them. */
export function hourChoices(offered: readonly number[], stored: number): { value: string; label: string }[] {
  return [...new Set([...offered, stored])]
    .sort((a, b) => a - b)
    .map((h) => ({ value: String(h), label: h % 24 === 0 && h > 24 ? m.sandbox_req_days({ count: h / 24 }) : h === 1 ? m.sandbox_req_hour() : m.sandbox_req_hours({ count: h }) }));
}
