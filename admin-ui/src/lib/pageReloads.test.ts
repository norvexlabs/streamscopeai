import { describe, expect, it } from 'vitest';
import { markSkeleton, nextMark, type LoadMark } from '#lib/loadView.js';
import { PageReloads, QueuedScopeLoads } from '#lib/pageReloads.js';
import { LOAD_STALE_MS, type ReloadCause } from '#lib/refreshCycle.svelte.js';

/** Let every pending microtask run. */
const settle = () => new Promise<void>((done) => setTimeout(done, 0));

/**
 * A page: its loaders (`usePeriodicLoad`) and their views (`useLoadView`) over
 * one published state. A view re-reads the state in a microtask after a change,
 * as an effect does, and every skeleton it drew is kept.
 */
class PageUnderTest {
	scope = 0;
	readonly queued = new QueuedScopeLoads();
	scopeLoadQueued = false;
	readonly loaders: LoaderUnderTest[] = [];
	#scheduled = false;

	changed(): void {
		if (this.#scheduled) return;
		this.#scheduled = true;
		queueMicrotask(() => {
			this.#scheduled = false;
			for (const loader of this.loaders) loader.render();
		});
	}

	/** The header's period or workspace changed: every loader hears it. */
	chooseScope(): void {
		this.scope += 1;
		for (const loader of this.loaders) loader.load('scope');
		this.changed();
	}

	/** A tab or a page filter: the scope moves, no load is asked for. */
	changeUrl(): void {
		this.scope += 1;
		this.changed();
	}
}

class LoaderUnderTest {
	loading = false;
	mark: LoadMark = { loadedScope: null, awaiting: false };
	readonly drawn: boolean[] = [];
	readonly causes: ReloadCause[] = [];
	readonly #page: PageUnderTest;
	readonly #reloads: PageReloads;
	#end: ((failure?: Error) => void) | null = null;

	constructor(page: PageUnderTest) {
		this.#page = page;
		this.#reloads = new PageReloads((cause) => this.#read(cause), (queued) => this.#publish(queued));
		page.loaders.push(this);
	}

	load(cause: ReloadCause): void {
		void this.#reloads.trigger(() => this.#read(cause), cause).catch(() => {});
	}

	/** The load now running answers, or fails. */
	async answer(failure?: Error): Promise<void> {
		const end = this.#end;
		if (!end) throw new Error('no load is running');
		this.#end = null;
		end(failure);
		await settle();
	}

	/** What `usePeriodicLoad` does when its page goes. */
	destroy(): void {
		this.#page.loaders.splice(this.#page.loaders.indexOf(this), 1);
		this.#publish(false);
	}

	render(): void {
		const page = this.#page;
		this.drawn.push(this.skeleton);
		this.mark = nextMark(this.mark, this.loading, page.scopeLoadQueued, page.scope);
	}

	get skeleton(): boolean {
		return markSkeleton(this.mark, this.loading, this.#page.scopeLoadQueued, this.#page.scope);
	}

	#publish(queued: boolean): void {
		this.#page.queued.set(this, queued, 0);
		this.#page.scopeLoadQueued = this.#page.queued.any(0);
		this.#page.changed();
	}

	async #read(cause: ReloadCause): Promise<void> {
		this.causes.push(cause);
		this.loading = true;
		this.#page.changed();
		try {
			await new Promise<void>((done, fail) => {
				this.#end = (failure) => (failure ? fail(failure) : done());
			});
		} finally {
			this.loading = false;
			this.#page.changed();
		}
	}
}

/** A page of `count` loaders whose figures for scope 0 are on screen. */
async function shown(count = 1): Promise<{ page: PageUnderTest; loaders: LoaderUnderTest[] }> {
	const page = new PageUnderTest();
	const loaders = Array.from({ length: count }, () => new LoaderUnderTest(page));
	for (const loader of loaders) loader.load('refresh');
	await settle();
	for (const loader of loaders) {
		expect(loader.skeleton, 'the first load shows it').toBe(true);
		await loader.answer();
		expect(loader.skeleton).toBe(false);
	}
	return { page, loaders };
}

describe('a period chosen while a refresh runs', () => {
	it('keeps_the_skeleton_until_its_own_load_answers', async () => {
		const { page, loaders: [loader] } = await shown();
		loader.load('refresh');
		await settle();
		expect(loader.skeleton, 'a refresh keeps the figures').toBe(false);
		page.chooseScope();
		await settle();
		expect(loader.skeleton).toBe(true);
		loader.drawn.length = 0;
		await loader.answer();
		expect(loader.causes.at(-1)).toBe('scope');
		// Drawn between the two loads too: a gap would mount what the page shows,
		// with its own loads, only to take it away again.
		expect(loader.drawn).not.toContain(false);
		expect(loader.skeleton, 'the figures of the period before stand under the new one').toBe(true);
		await loader.answer();
		expect(loader.skeleton).toBe(false);
		expect(page.scopeLoadQueued).toBe(false);
	});

	it('shows it too when that refresh fails', async () => {
		const { page, loaders: [loader] } = await shown();
		loader.load('refresh');
		page.chooseScope();
		await settle();
		await loader.answer(new Error('refused'));
		expect(loader.skeleton).toBe(true);
		await loader.answer(new Error('refused'));
		expect(loader.skeleton, 'a failed load is over').toBe(false);
		// The next refresh keeps what is shown: nothing stayed set.
		loader.load('refresh');
		await settle();
		expect(page.scopeLoadQueued).toBe(false);
		expect(loader.skeleton).toBe(false);
	});

	it('is one scope load, however many refreshes joined it', async () => {
		const { page, loaders: [loader] } = await shown();
		loader.load('refresh');
		page.chooseScope();
		page.chooseScope();
		loader.load('refresh');
		await settle();
		loader.causes.length = 0;
		await loader.answer();
		expect(loader.causes).toEqual(['scope']);
		await loader.answer();
		expect(loader.causes).toEqual(['scope']);
		expect(loader.skeleton).toBe(false);
	});

	it('is not set by a URL change alone, nor by a refresh that joined a refresh', async () => {
		const { page, loaders: [loader] } = await shown();
		loader.load('refresh');
		page.changeUrl();
		loader.load('refresh');
		await settle();
		expect(page.scopeLoadQueued).toBe(false);
		await loader.answer();
		// The refresh that ended answers the page as it now is; the joined one keeps it.
		expect(loader.loading).toBe(true);
		expect(loader.skeleton).toBe(false);
	});

	it('is not set when nothing runs: the load starts at once', async () => {
		const { page, loaders: [loader] } = await shown();
		page.chooseScope();
		expect(page.scopeLoadQueued).toBe(false);
		await settle();
		expect(loader.skeleton).toBe(true);
		await loader.answer();
		expect(loader.skeleton).toBe(false);
	});
});

describe('two loaders on one page', () => {
	it('a view whose loader was idle loads at once, and is loaded when the other one has caught up', async () => {
		const { page, loaders: [slow, quick] } = await shown(2);
		slow.load('refresh');
		await settle();
		page.chooseScope();
		await settle();
		expect([slow.skeleton, quick.skeleton]).toEqual([true, true]);
		await quick.answer();
		await slow.answer(); // the refresh: its scope load starts, and the wait is over
		expect(page.scopeLoadQueued).toBe(false);
		expect([slow.skeleton, quick.skeleton]).toEqual([true, false]);
		await slow.answer();
		quick.load('refresh');
		await settle();
		expect([slow.skeleton, quick.skeleton], 'neither is left marked').toEqual([false, false]);
	});

	it('one that leaves takes its wait with it', async () => {
		const { page, loaders: [gone, stays] } = await shown(2);
		gone.load('refresh');
		await settle();
		page.chooseScope();
		await settle();
		expect(page.scopeLoadQueued).toBe(true);
		gone.destroy();
		expect(page.scopeLoadQueued).toBe(false);
		await stays.answer();
		expect(stays.skeleton).toBe(false);
		// Its runs end after it: they set nothing again.
		await gone.answer();
		await gone.answer();
		expect(page.scopeLoadQueued).toBe(false);
	});

	it('one still waiting holds the flag when the other leaves — the positive control', async () => {
		const { page, loaders: [first, second] } = await shown(2);
		first.load('refresh');
		second.load('refresh');
		await settle();
		page.chooseScope();
		first.destroy();
		expect(page.scopeLoadQueued).toBe(true);
	});
});

describe('QueuedScopeLoads', () => {
	it('stops counting a wait behind a load that never ends — on both sides of the bound', () => {
		const queued = new QueuedScopeLoads();
		const loader = {};
		queued.set(loader, true, 1_000);
		// Said again by a later trigger: the wait is as old as its first.
		queued.set(loader, true, 1_000 + LOAD_STALE_MS / 2);
		expect(queued.any(1_000 + LOAD_STALE_MS - 1)).toBe(true);
		expect(queued.any(1_000 + LOAD_STALE_MS)).toBe(false);
	});
});
