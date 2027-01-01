import { onDestroy } from 'svelte';

/** What the leave guard needs to know of a form. */
export interface UnsavedForm {
	readonly dirty: boolean;
	discard: () => void;
}

/** Every form on screen. The leave guard asks once for all of them. */
const drafts = new Set<UnsavedForm>();

/** Makes the leave guard ask for a form that keeps its values itself, for as
 *  long as the component is on screen. */
export function guardUnsaved(form: UnsavedForm): void {
	drafts.add(form);
	onDestroy(() => void drafts.delete(form));
}

export function hasUnsaved(): boolean {
	return [...drafts].some((d) => d.dirty);
}

export function discardAll(): void {
	for (const d of drafts) d.discard();
}

/** One key of a group brings the whole group. */
function addGroups<K>(keys: Set<K>, groups: readonly (readonly K[])[]): void {
	for (const group of groups) if (group.some((k) => keys.has(k))) group.forEach((k) => keys.add(k));
}

/**
 * A form's values beside what is stored. It is seeded by the read that opened
 * the form and by its own save. A later read goes through `reread`: a new seed
 * would drop what is being typed.
 */
export class Draft<T extends object> {
	value = $state() as T;
	#stored = $state.raw('');

	constructor(initial: T) {
		this.seed(initial);
	}

	get dirty(): boolean {
		return JSON.stringify(this.value) !== this.#stored;
	}

	/** The values the form was seeded with: what an edit is measured against. */
	get stored(): T {
		return JSON.parse(this.#stored) as T;
	}

	/** Whether a number that is stored was emptied. The settings API reads it as
	 *  "not sent": it stores nothing and answers that all went well. */
	get blank(): boolean {
		const now = this.value as Record<string, unknown>;
		const stored = JSON.parse(this.#stored) as Record<string, unknown>;
		return Object.entries(stored).some(([k, v]) => typeof v === 'number' && typeof now[k] !== 'number');
	}

	/** Whether this value differs from what is stored. */
	changed(key: keyof T): boolean {
		const stored = JSON.parse(this.#stored) as T;
		return JSON.stringify(this.value[key]) !== JSON.stringify(stored[key]);
	}

	/** Only the values that changed: a form open since yesterday does not store
	 *  its old view of the others. Keys that are one setting, stored whole, are
	 *  named in `together`: one of them changed sends them all. */
	changes(together: readonly (readonly (keyof T)[])[] = []): Partial<T> {
		const now = this.snapshot();
		const keys = new Set((Object.keys(now as object) as (keyof T)[]).filter((k) => this.changed(k)));
		addGroups(keys, together);
		return Object.fromEntries([...keys].map((k) => [k, now[k]])) as Partial<T>;
	}

	/** The values as the server holds them. */
	seed(stored: T): void {
		this.#stored = JSON.stringify(stored);
		this.discard();
	}

	/** A save was accepted: `sent` is what it carried, `stored` what the server
	 *  kept of it. What was typed while it ran stays, and stays unsaved. */
	saved(sent: T, stored: T = sent): void {
		if (JSON.stringify(this.value) === JSON.stringify(sent)) this.seed(stored);
		else this.#stored = JSON.stringify(stored);
	}

	/** `saved`, for a form that sends only its `changes`: `stored` is all the
	 *  server holds now. A value not typed during the save becomes the server's,
	 *  so the next save does not send an old one back. Values that only make
	 *  sense together are named in `together`: one of them typed keeps them all. */
	savedChanges(sent: T, stored: T, together: readonly (readonly (keyof T)[])[] = []): void {
		const now = this.snapshot();
		// The keys of both: an emptied number is `undefined`, which a snapshot leaves out.
		const typed = new Set(
			(Object.keys({ ...sent, ...now }) as (keyof T)[]).filter((k) => JSON.stringify(now[k]) !== JSON.stringify(sent[k])),
		);
		addGroups(typed, together);
		this.seed(stored);
		if (typed.size) this.value = { ...this.value, ...Object.fromEntries([...typed].map((k) => [k, now[k]])) };
	}

	/** The page read again what is stored: a value nobody typed becomes the
	 *  server's, so the form neither shows nor sends an old one. */
	reread(stored: T, together: readonly (readonly (keyof T)[])[] = []): void {
		this.savedChanges(this.stored, stored, together);
	}

	discard(): void {
		this.value = JSON.parse(this.#stored) as T;
	}

	/** The values to send: a copy the form can no longer change. */
	snapshot(): T {
		return JSON.parse(JSON.stringify(this.value)) as T;
	}

	/** Counts for the leave guard until the returned function is called. */
	watch(): () => void {
		drafts.add(this);
		return () => void drafts.delete(this);
	}
}

/** A `Draft` the leave guard knows for as long as the component is on screen.
 *  `T` is plain JSON: an `undefined` member reads as an absent one. */
export function useDraft<T extends object>(initial: T): Draft<T> {
	const draft = new Draft(initial);
	onDestroy(draft.watch());
	return draft;
}
