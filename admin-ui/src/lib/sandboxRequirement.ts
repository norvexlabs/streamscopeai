import type { components } from './generated/api-types';

export type Requirement = components['schemas']['SandboxRequirement'];

/** What each mode does, in the words the console shows under the choice. */
export const REQUIREMENTS: { value: Requirement; label: string; explained: string }[] = [
  { value: 'off', label: 'Off', explained: 'The gateway does not ask where a request comes from.' },
  {
    value: 'observe',
    label: 'Observe',
    explained:
      'Every request is accepted. To list those sent from outside ssai run, open Badges in the Audit Log and click Sandbox twice: the list shows the requests without it.',
  },
  {
    value: 'enforce',
    label: 'Enforce',
    explained:
      'A person\u2019s request is refused unless it comes from ssai run in a sandbox. Service accounts are never refused. Pass-through keys are not refused, and are listed as outside the sandbox. Apps that send each person\u2019s own sign-in are refused.',
  },
];

/** The hours a select offers, with the stored value when it is none of them. */
export function hourChoices(offered: readonly number[], stored: number): { value: string; label: string }[] {
  return [...new Set([...offered, stored])]
    .sort((a, b) => a - b)
    .map((h) => ({ value: String(h), label: h % 24 === 0 && h > 24 ? `${h / 24} days` : h === 1 ? '1 hour' : `${h} hours` }));
}
