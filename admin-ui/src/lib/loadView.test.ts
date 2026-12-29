import { describe, expect, it } from 'vitest';
import { markSkeleton, nextMark, refreshSkipped, refreshViewSkeleton, showSkeleton } from '#lib/loadView.js';

describe('showSkeleton', () => {
	it('shows it on the first load', () => {
		expect(showSkeleton(true, null, 0)).toBe(true);
	});

	it('keeps what is shown on a reload in the same scope — a refresh never blinks', () => {
		expect(showSkeleton(true, 3, 3)).toBe(false);
	});

	it('shows it on a load after a scope change — old data never passes for current', () => {
		expect(showSkeleton(true, 3, 4)).toBe(true);
	});

	it('never shows it while nothing is loading — the positive control', () => {
		expect(showSkeleton(false, null, 0)).toBe(false);
		expect(showSkeleton(false, 3, 4)).toBe(false);
	});
});

describe('the mark of a view', () => {
	const loaded = { loadedScope: 3, awaiting: false };

	it('is loaded for the current scope once nothing loads', () => {
		expect(nextMark({ loadedScope: 3, awaiting: true }, false, false, 4)).toEqual({ loadedScope: 4, awaiting: false });
		// A change that reloads nothing of it: a tab, an anchor.
		expect(nextMark(loaded, false, false, 4)).toEqual({ loadedScope: 4, awaiting: false });
	});

	it('is the same object while nothing changes', () => {
		expect(nextMark(loaded, false, false, 3)).toBe(loaded);
		const loading = nextMark(loaded, true, false, 3);
		expect(loading).not.toBe(loaded);
		expect(nextMark(loading, true, true, 4)).toBe(loading);
	});

	it('waits while a scope load is queued', () => {
		const ended = nextMark(nextMark(loaded, true, false, 3), false, true, 4);
		expect(ended.loadedScope).toBe(3);
		expect(markSkeleton(ended, false, true, 4)).toBe(true);
	});

	it('hides nothing of a view that was not loading', () => {
		const idle = nextMark(loaded, false, true, 4);
		expect(markSkeleton(idle, false, true, 4)).toBe(false);
		// Its own load answers the new scope, so it shows the skeleton.
		expect(markSkeleton(idle, true, false, 4)).toBe(true);
	});
});

describe('a list the viewer drives', () => {
	it('a refresh keeps the rows; a load the page starts shows the skeleton', () => {
		expect(refreshViewSkeleton(false, true, true)).toBe(false);
		expect(refreshViewSkeleton(false, true, false)).toBe(true);
	});

	it('a scope change shows it whatever is in flight; nothing loading shows nothing', () => {
		expect(refreshViewSkeleton(true, true, true)).toBe(true);
		expect(refreshViewSkeleton(false, false, false)).toBe(false);
	});

	it('a refresh waits out the page own load, and only it', () => {
		expect(refreshSkipped(true)).toBe(true);
		expect(refreshSkipped(false)).toBe(false);
	});
});
