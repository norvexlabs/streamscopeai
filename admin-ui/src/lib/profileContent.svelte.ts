/**
 * The switches of one profile, read and changed. Each change is stored at once, one
 * after the other: an answer holds the whole list, and the last must be the latest.
 */
import { adminApi } from '#lib/api-client.js';
import { extractError } from '#lib/api-helpers.js';
import { LatestRead } from '#lib/latestRead.js';
import type { ProfileSwitch, SwitchChange } from '#lib/profileSwitches.js';

/** The kinds of profile that pick among the items of a catalog. */
export type CatalogKind = 'transform' | 'expert';

type Answer = Promise<{ data: ProfileSwitch[]; error?: undefined } | { data?: undefined; error: unknown }>;

/** What the profile says of each item of the catalog. */
export async function readSwitches(kind: CatalogKind, id: string): Answer {
	const at = { params: { path: { id } } };
	if (kind === 'expert') {
		const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/expert', at);
		return data ? { data: data.experts } : { error };
	}
	const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/transform', at);
	return data ? { data: data.programs } : { error };
}

async function writeSwitch(kind: CatalogKind, id: string, change: SwitchChange): Answer {
	const params = { path: { id } };
	if (kind === 'expert') {
		const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}/expert', { params, body: { experts: [change] } });
		return data ? { data: data.experts } : { error };
	}
	const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}/transform', { params, body: { programs: [change] } });
	return data ? { data: data.programs } : { error };
}

export class ProfileSwitches {
	/** By the id of the item; `null` until they are read. */
	entries = $state.raw<ReadonlyMap<string, ProfileSwitch> | null>(null);
	/** Why they could not be read; empty otherwise. */
	error = $state('');
	/** Grows with each change stored. */
	changes = $state(0);
	#reads = new LatestRead();
	#queue: Promise<unknown> = Promise.resolve();

	constructor(
		readonly kind: CatalogKind,
		readonly profileId: string,
	) {}

	async load(): Promise<void> {
		const landed = this.#reads.begin(this.profileId);
		const { data, error } = await readSwitches(this.kind, this.profileId);
		if (!landed()) return;
		if (data) this.#show(data);
		this.error = data ? '' : extractError(error);
	}

	/** Stores one switch; answers why it was refused, or `null`. */
	change(change: SwitchChange): Promise<string | null> {
		const stored = this.#queue.then(async () => {
			const { data, error } = await writeSwitch(this.kind, this.profileId, change);
			if (!data) return extractError(error);
			// A read under way began before this change.
			this.#reads.begin(this.profileId);
			this.#show(data);
			this.changes += 1;
			return null;
		});
		this.#queue = stored;
		return stored;
	}

	#show(all: ProfileSwitch[]) {
		this.entries = new Map(all.map((s) => [s.id, s]));
	}
}
