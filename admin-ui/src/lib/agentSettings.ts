const hour = (h: number) => `${String(h).padStart(2, '0')}:00`;

/** The run window in words, in UTC. An end before the start is the next day's;
 *  the two equal are no window at all. */
export function windowText(start: number, end: number): { text: string; never: boolean } {
	if (start === end) return { text: 'The two hours are the same, so the agent never runs.', never: true };
	const length = (end - start + 24) % 24;
	const day = end < start ? ' the next day' : '';
	return { text: `Runs from ${hour(start)} to ${hour(end)}${day} UTC (${length} h).`, never: false };
}
