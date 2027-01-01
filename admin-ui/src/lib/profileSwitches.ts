/**
 * What a profile says of the items of a catalog, for every kind of profile that
 * picks among named things (transform programs, experts). The server settles what
 * runs; this words it and says what a click sends.
 */
import type { components } from '#lib/generated/api-types.js';

export type ProfileSwitch = components['schemas']['ProfileSwitch'];
export type SwitchChange = components['schemas']['SwitchChange'];

/** Where the state of an item comes from, on a Layered profile; `null` on any other. */
export type SwitchOrigin = 'default' | 'changed' | 'same';

export function originOf(entry: ProfileSwitch): SwitchOrigin | null {
	if (entry.inherited === null || entry.inherited === undefined) return null;
	if (entry.own === null || entry.own === undefined) return 'default';
	return entry.own === entry.inherited ? 'same' : 'changed';
}

/** What a click on the switch stores. On a Layered profile, back to the state of
 *  the Default is to follow it again: a choice that differs in nothing is no choice. */
export function switched(entry: ProfileSwitch, on: boolean): SwitchChange {
	return { id: entry.id, enabled: entry.inherited === on ? null : on };
}

/** What a promotion changes for the workspaces that follow the Default. */
export function promotionDiff(base: readonly ProfileSwitch[], promoted: readonly ProfileSwitch[]): { starts: string[]; stops: string[] } {
	const running = (all: readonly ProfileSwitch[]) => new Set(all.filter((s) => s.runs).map((s) => s.id));
	const [before, after] = [running(base), running(promoted)];
	return {
		starts: promoted.filter((s) => s.runs && !before.has(s.id)).map((s) => s.name),
		stops: base.filter((s) => s.runs && !after.has(s.id)).map((s) => s.name),
	};
}
