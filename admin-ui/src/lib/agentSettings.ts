import { m } from '#lib/paraglide/messages.js';

const hour = (h: number) => `${String(h).padStart(2, '0')}:00`;

/** The run window in words, in UTC. An end before the start is the next day's;
 *  the two equal are no window at all. */
export function windowText(start: number, end: number): { text: string; never: boolean } {
	if (start === end) return { text: m.agent_window_never(), never: true };
	const window = { start: hour(start), end: hour(end), hours: (end - start + 24) % 24 };
	return { text: end < start ? m.agent_window_runs_next_day(window) : m.agent_window_runs(window), never: false };
}
