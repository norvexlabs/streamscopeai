// When a view shows its loading skeleton, and when it keeps what it shows
// while a load runs. One rule for every dashboard surface (<StatCard>,
// <Panel>, <ChartCard>, sections with their own spinner) — `useLoadView` in
// `loadView.svelte.ts` binds it to a component.
//
//  - The first load shows the skeleton: there is nothing to keep.
//  - A load after a scope change (period, workspace, URL) shows the skeleton:
//    what is on screen describes another view and must not pass for current.
//  - Any other load (a refresh, an auto-refresh tick) keeps what is shown —
//    content or empty state — until the new data lands, so a live dashboard
//    never blinks.
//  - A scope change during a load waits for it (`refreshCycle.scopeLoadQueued`):
//    the load that ends answers the scope before, so the skeleton stays until
//    the waiting one has answered.
//
// `loadedScope` is the scope generation of the last finished load, or null
// before any.
export function showSkeleton(loading: boolean, loadedScope: number | null, scope: number): boolean {
	return loading && loadedScope !== scope;
}

/** What a view remembers of its loads. */
export interface LoadMark {
	/** The scope its last finished load answered, or null before any. */
	readonly loadedScope: number | null;
	/** A load ran since: the view waits for an answer. */
	readonly awaiting: boolean;
}

/**
 * The mark after `loading`, `queued` or `scope` moved. A view that is not
 * loading is loaded for the current scope: its load ended, or the change
 * reloads nothing of it (a tab, an anchor, a URL a page does not load from).
 * While a scope load is queued it is neither: what it holds answers the scope
 * before, so the mark waits — for the end of the queue, never for a load of this
 * view, which may have none to come. An unchanged mark is the same object, so a
 * reader is not told of a change there was not.
 */
export function nextMark(mark: LoadMark, loading: boolean, queued: boolean, scope: number): LoadMark {
	if (loading) return mark.awaiting ? mark : { ...mark, awaiting: true };
	if (queued || (mark.loadedScope === scope && !mark.awaiting)) return mark;
	return { loadedScope: scope, awaiting: false };
}

/**
 * The skeleton of a view: `showSkeleton`, where a view whose load ended with a
 * scope load queued behind it is still loading. A view that was not loading
 * keeps what it shows until a load of its own starts.
 */
export function markSkeleton(mark: LoadMark, loading: boolean, queued: boolean, scope: number): boolean {
	return showSkeleton(loading || (queued && mark.awaiting), mark.loadedScope, scope);
}

// A list the viewer drives (`useRefreshView`): only a refresh keeps what is
// shown. `scopeSkeleton` is `showSkeleton`'s answer; `byRefresh` says the load
// now running was started by a refresh.

/** The skeleton: a scope change, or a load the page started itself. */
export function refreshViewSkeleton(scopeSkeleton: boolean, loading: boolean, byRefresh: boolean): boolean {
	return scopeSkeleton || (loading && !byRefresh);
}

/** A refresh arriving during the page's own load is dropped: that load is
 *  newer than anything the refresh would read, and superseding it would hide
 *  its skeleton. */
export function refreshSkipped(loading: boolean): boolean {
	return loading;
}
