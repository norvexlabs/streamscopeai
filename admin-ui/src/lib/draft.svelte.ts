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

/**
 * A form's values beside what is stored. It is seeded by the read that opened
 * the form and by its own save, never by a later re-read: that would drop what
 * is being typed.
 */
export class Draft<T> {
	value = $state() as T;
	#stored = $state.raw('');

	constructor(initial: T) {
		this.seed(initial);
	}

	get dirty(): boolean {
		return JSON.stringify(this.value) !== this.#stored;
	}

	/** Whether a number that is stored was emptied. The settings API reads it as
	 *  "not sent": it stores nothing and answers that all went well. */
	get blank(): boolean {
		const now = this.value as Record<string, unknown>;
		const stored = JSON.parse(this.#stored) as Record<string, unknown>;
		return Object.entries(stored).some(([k, v]) => typeof v === 'number' && typeof now[k] !== 'number');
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
export function useDraft<T>(initial: T): Draft<T> {
	const draft = new Draft(initial);
	onDestroy(draft.watch());
	return draft;
}
