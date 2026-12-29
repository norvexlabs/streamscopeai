<script lang="ts">
	import type { Snippet } from 'svelte';
	import ReadError from '#lib/components/dashboard/ReadError.svelte';

	// PeriodSelector is global (header bar) — driven by `consoleScope.period`. Pages
	// only need to read it; the scaffold doesn't render its own.
	let {
		title,
		subtitle,
		error,
		filters,
		children,
	}: {
		title: string;
		subtitle?: string;
		/** What could not be read, said once above the page. */
		error?: string;
		/** Optional in-page filter chips (e.g. KindChip on Sessions / Audit / Tool Calls). */
		filters?: Snippet;
		/** Page body — chart grid, tables, etc. */
		children: Snippet;
	} = $props();
</script>

<div class="flex items-center justify-between gap-4 mb-4">
	<div class="flex flex-wrap items-baseline gap-x-3 min-w-0">
		<h1 class="text-xl font-semibold text-(--text-primary) truncate">{title}</h1>
		{#if subtitle}
			<p class="text-[13px] text-(--text-tertiary)">{subtitle}</p>
		{/if}
	</div>
	{#if filters}
		<div class="flex items-center gap-2 shrink-0">{@render filters()}</div>
	{/if}
</div>

<ReadError {error} />

{@render children()}
