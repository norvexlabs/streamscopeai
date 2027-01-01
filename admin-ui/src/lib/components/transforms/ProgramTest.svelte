<script lang="ts">
  // Runs the code on screen, saved or not, on an example.
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { m } from '#lib/paraglide/messages.js';
  import type { ProgramForm } from '#lib/transformProgram.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';

  let { form }: { form: ProgramForm } = $props();

  // i18n-ok: an example of a request
  let context = $state(`{
  "system_prompt": "You are a helpful assistant.",
  "messages": [
    {"role": "user", "content": "Hello, how are you?"},
    {"role": "assistant", "content": "I'm doing well, thanks!"},
    {"role": "user", "content": "What is 2+2?"}
  ],
  "tools": [],
  "model": "gpt-4o",
  "user_id": "test-user",
  "app_id": null,
  "api_version": "chat_completions",
  "metadata": {}
}`);
  let running = $state(false);
  let error = $state('');
  /** What the last run gave back, as text. */
  let result = $state('');

  function read(text: string): { context: Record<string, never> } | { problem: string } {
    try {
      return { context: JSON.parse(text) };
    } catch (e: unknown) {
      return { problem: e instanceof Error ? e.message : String(e) };
    }
  }

  async function run() {
    result = '';
    error = '';
    const example = read(context);
    if ('problem' in example) {
      error = m.transform_test_not_json({ reason: example.problem });
      return;
    }
    running = true;
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/transforms/programs/actions/test', {
      body: { source: form.source, context: example.context, match_mode: form.match_mode, trigger_regex: form.trigger_regex },
    });
    running = false;
    if (refused) error = extractError(refused, m.common_test_failed());
    else if (data.success) result = JSON.stringify(data.result ?? null, null, 2);
    else error = data.error ?? m.common_test_failed();
  }
</script>

<section class="card space-y-3 p-5" aria-label={m.transform_test_context()}>
  <div class="flex items-center justify-between gap-3">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.transform_test_context()}</h2>
    <button type="button" onclick={() => void run()} disabled={running} class="btn-secondary">{running ? m.transform_test_running() : m.transform_test_run()}</button>
  </div>
  <p class="text-xs text-(--text-secondary)">{m.transform_test_help()}</p>
  <TextArea mono rows={14} bind:value={context} spellcheck={false} aria-label={m.transform_test_context()} />
  <FormError message={error} />
  {#if result}
    <div role="status">
      <h3 class="mb-1 text-xs font-medium text-(--text-secondary)">{m.transform_test_result()}</h3>
      <pre class="max-h-96 overflow-auto rounded-lg border border-(--border) bg-(--bg-primary) px-3 py-2 font-mono text-xs whitespace-pre-wrap text-(--text-primary)" data-testid="transform-test-result">{result}</pre>
    </div>
  {/if}
</section>
