<script lang="ts">
  /** What one upstream Test returned: a one-line verdict, who acts next and
   *  where (with the editor, when the fix is the upstream's own settings),
   *  then the tools, prompts and resources the upstream lists. */
  import { m } from '#lib/paraglide/messages.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { upstreamTestSummary, type UpstreamTestResult } from '#lib/mcp/upstreamTest.js';

  let { result, onedit }: { result: UpstreamTestResult; onedit?: () => void } = $props();

  const summary = $derived(upstreamTestSummary(result));
  const SEVERITY = { ok: 'success', pending: 'info', error: 'error' } as const;
</script>

<div class="space-y-2" data-testid="upstream-test-result" data-status={result.status}>
  <FormError severity={SEVERITY[summary.tone]}>
    <span data-testid="upstream-test-summary">{summary.text}</span>
    {#if summary.next}<span data-testid="upstream-test-next" class="mt-1 block font-medium">{summary.next}</span>{/if}
    {#if summary.fix === 'edit' && onedit}
      <button type="button" data-testid="upstream-test-fix" class="font-medium underline" onclick={onedit}>{m.mcp_test_open_settings()}</button>
    {/if}
  </FormError>
  {#if result.builtin_status}
    <p class="text-xs text-(--text-secondary)">
      {result.builtin_status.has_backend ? m.mcp_test_backend_set() : m.mcp_test_backend_none()} ·
      {result.builtin_status.has_credential ? m.mcp_test_credential_set() : m.mcp_test_credential_none()}
    </p>
  {/if}
  {#if result.tools.length > 0}
    <div>
      <div class="mb-1 text-xs font-medium text-(--text-secondary)">{m.mcp_tools_count({ count: result.tools.length })}</div>
      <div class="flex flex-wrap gap-1">
        {#each result.tools as t, i (i)}
          <code title={t.description ?? ''} class="text-xs font-mono px-1.5 py-0.5 rounded-sm bg-(--bg-primary) text-(--text-primary) border border-(--border)">{t.name}</code>
        {/each}
      </div>
    </div>
  {/if}
  {#if result.prompts.length > 0}
    <div>
      <div class="mb-1 text-xs font-medium text-(--text-secondary)">{m.mcp_prompts_count({ count: result.prompts.length })}</div>
      <div class="flex flex-wrap gap-1">
        {#each result.prompts as p, i (i)}
          <code title={p.description ?? ''} class="text-xs font-mono px-1.5 py-0.5 rounded-sm bg-(--bg-primary) text-(--text-primary) border border-(--border)">{p.name}</code>
        {/each}
      </div>
    </div>
  {/if}
  {#if result.resources.length > 0}
    <div>
      <div class="mb-1 text-xs font-medium text-(--text-secondary)">{m.mcp_resources_count({ count: result.resources.length })}</div>
      <ul class="text-xs space-y-0.5">
        {#each result.resources as res, i (i)}
          <li class="text-(--text-secondary)">
            <code class="font-mono text-(--text-primary)">{res.uri}</code>{#if res.name}{' '}— {res.name}{/if}
          </li>
        {/each}
      </ul>
    </div>
  {/if}
</div>
