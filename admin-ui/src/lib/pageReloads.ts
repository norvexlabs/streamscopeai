import { LOAD_STALE_MS, type ReloadCause } from '#lib/refreshCycle.svelte.js';
import { singleFlight } from '#lib/singleFlight.js';

/**
 * One page loader's runs (`usePeriodicLoad`): one at a time, every trigger that
 * arrives meanwhile joined into one trailing run, which is told its cause — a
 * scope change if any of its triggers was one.
 *
 * `onQueued(true)` says a scope change is waiting for that trailing run: what a
 * view loads until then answers the scope before (`#lib/loadView.js`).
 * `onQueued(false)` follows the moment the run that answers it starts, whatever
 * became of the run before it, so the mark never outlives the wait.
 */
export class PageReloads {
	/** What the trailing run answers; null while no trigger waits for one. */
	#trailing: ReloadCause | null = null;
	readonly #run: (first: () => Promise<void> | void) => Promise<void>;
	readonly #onQueued: (queued: boolean) => void;

	constructor(trailing: (cause: ReloadCause) => Promise<void> | void, onQueued: (queued: boolean) => void) {
		this.#onQueued = onQueued;
		this.#run = singleFlight(() => {
			const cause = this.#trailing ?? 'refresh';
			this.#wait(null);
			return trailing(cause);
		});
	}

	/** Run `first` now, or join the trailing run while another is under way. */
	trigger(first: () => Promise<void> | void, cause?: ReloadCause): Promise<void> {
		if (cause) this.#wait(this.#trailing === 'scope' ? 'scope' : cause);
		return this.#run(() => {
			// Nothing was running: this run answers its own trigger.
			this.#wait(null);
			return first();
		});
	}

	#wait(cause: ReloadCause | null): void {
		this.#trailing = cause;
		this.#onQueued(cause === 'scope');
	}
}

/**
 * The page loaders with a scope change waiting, across every mounted one. A
 * wait older than `LOAD_STALE_MS` is not counted: it stands behind a request
 * that never answers, and must not hold every other view of the page.
 */
export class QueuedScopeLoads {
	readonly #since = new Map<object, number>();

	set(loader: object, queued: boolean, now: number): void {
		if (!queued) this.#since.delete(loader);
		else if (!this.#since.has(loader)) this.#since.set(loader, now);
	}

	any(now: number): boolean {
		for (const since of this.#since.values()) if (now - since < LOAD_STALE_MS) return true;
		return false;
	}
}
