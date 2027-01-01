import { beforeEach, describe, expect, it, vi } from 'vitest';

const router = vi.hoisted(() => ({ page: { url: new URL('http://a/x') }, navigating: { to: null as { url: URL } | null }, goto: vi.fn() }));
vi.mock('$app/state', () => ({ page: router.page, navigating: router.navigating }));
vi.mock('$app/navigation', () => ({ goto: router.goto }));

import { pageAddress, setTabParam } from './tabs.js';

const at = (page: string, to?: string) => {
	router.page.url = new URL(page, 'http://a');
	router.navigating.to = to ? { url: new URL(to, 'http://a') } : null;
};
const went = () => router.goto.mock.calls.map(([url]: URL[]) => url.pathname + url.search);

beforeEach(() => router.goto.mockReset());

describe('the tab in the address', () => {
	it('goes_through_the_router_and_keeps_the_rest', () => {
		at('/x?user=dana&tab=one');
		setTabParam('two');
		expect(went()).toEqual(['/x?user=dana&tab=two']);
	});

	it('is_not_written_twice', () => {
		at('/x?tab=two');
		setTabParam('two');
		at('/x?tab=one', '/x?tab=two');
		setTabParam('two');
		expect(went()).toEqual([]);
	});

	it('is_built_on_a_change_of_this_page_under_way_and_on_no_other_page', () => {
		at('/x?tab=one', '/x?tab=one&user=dana');
		setTabParam('two');
		expect(went()).toEqual(['/x?tab=two&user=dana']);
		at('/x?tab=one', '/y?tab=three');
		expect(pageAddress().href).toBe('http://a/x?tab=one');
	});
});
