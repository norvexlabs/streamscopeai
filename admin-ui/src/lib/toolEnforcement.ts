import type { components } from '#lib/generated/api-types.js';

/** A tool profile's mode as the console offers it: its own value, or (a
 *  Layered profile) `follow` — no value of its own, the Default's mode. */
export type ToolEnforcementChoice = components['schemas']['ToolEnforcement'] | 'follow';
