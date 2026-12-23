import { discardAll, hasUnsaved } from './draft.svelte.js';

/**
 * The one question asked before unsaved edits are left behind, by a link
 * (`<UnsavedGuard>`) or by a tab (`<Tabs>`, which moves without a navigation).
 */
class LeaveGuard {
	asking = $state(false);
	#answer: ((leave: boolean) => void) | null = null;

	/** Whether to go: at once when nothing is unsaved, else the user's answer. */
	ask(): Promise<boolean> {
		if (!hasUnsaved()) return Promise.resolve(true);
		this.#answer?.(false);
		this.asking = true;
		return new Promise((resolve) => (this.#answer = resolve));
	}

	settle(leave: boolean): void {
		if (leave) discardAll();
		this.asking = false;
		const answer = this.#answer;
		this.#answer = null;
		answer?.(leave);
	}
}

export const leaveGuard = new LeaveGuard();
