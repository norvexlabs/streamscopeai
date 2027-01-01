<script lang="ts">
  /**
   * What a new organisation still lacks, on the Overview until the administrator ends
   * the setup. A step is done when the organisation has the thing, wherever it was
   * added; the two models are chosen here, the rest on the page that owns it.
   */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import SetupModelModal from '#lib/components/dashboard/SetupModelModal.svelte';
  import { peopleCanWork, isModelStep, STEP_PAGE, STEP_TEXT, type ModelStep, type SetupStep, type StepName } from '#lib/setup.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';

  let { slug, onfinished }: { slug: string; onfinished: () => void } = $props();

  let steps = $state<SetupStep[]>([]);
  let loading = $state(true);
  let error = $state('');
  let finishing = $state(false);
  let choosing = $state<ModelStep | null>(null);
  const ready = $derived(peopleCanWork(steps));

  async function load() {
    const { data, error: failed } = await adminApi.GET('/api/v1/admin/setup');
    loading = false;
    error = failed ? extractError(failed) : '';
    if (data?.finished) onfinished();
    else if (data) steps = data.steps;
  }
  onMount(load);

  function choose(step: StepName) {
    if (isModelStep(step)) choosing = step;
  }

  async function finish() {
    const left = steps.filter((s) => !s.done).map((s) => STEP_TEXT[s.step].label());
    const message = left.length > 0 ? m.org_setup_finish_left({ steps: left.join(', ') }) : m.org_setup_finish_all();
    if (!(await ask({ title: m.org_setup_finish_title(), message, confirmLabel: m.org_setup_finish() }))) return;
    finishing = true;
    const { error: failed } = await adminApi.POST('/api/v1/admin/setup/actions/finish');
    finishing = false;
    if (failed) toast.error(m.org_setup_finish_failed(), { body: extractError(failed) });
    else onfinished();
  }
</script>

<section class="mb-6" aria-labelledby="setup-title" data-testid="setup-card">
  <div class="mb-3 flex flex-wrap items-end justify-between gap-3">
    <div class="min-w-0">
      <h2 id="setup-title" class="text-sm font-semibold text-(--text-primary)">{m.org_setup_title()}</h2>
      <p class="text-xs text-(--text-secondary)">{m.org_setup_intro()}</p>
    </div>
    <button type="button" class={ready ? 'btn-primary' : 'btn-secondary'} disabled={steps.length === 0 || error !== '' || finishing} onclick={finish}>{m.org_setup_finish()}</button>
  </div>
  <ListCard {loading} {error} errorTitle={m.org_setup_read_failed()} onretry={load} empty={false} emptyTitle="" label={m.org_setup_title()}>
    {#each steps as s (s.step)}
      <ListRow name={STEP_TEXT[s.step].label()} description={STEP_TEXT[s.step].help()} testid="setup-{s.step}">
        {#snippet figures()}
          {#if s.done}
            <StatusChip label={m.common_done()} icon="checkCircle" tone="success" status="done" />
          {:else if s.required}
            <StatusChip label={m.common_required()} icon="alert" tone="warning" status="required" />
          {:else}
            <StatusChip label={m.common_optional()} icon="clock" tone="neutral" status="optional" />
          {/if}
        {/snippet}
        {#snippet actions()}
          {#if s.done}
            <!-- As wide as the button of the other rows, so that the states line up. -->
            <span class="btn-secondary invisible" aria-hidden="true">{m.org_setup_set_up()}</span>
          {:else if isModelStep(s.step)}
            <button type="button" class="btn-secondary" aria-label={m.org_setup_do({ step: STEP_TEXT[s.step].label() })} onclick={() => choose(s.step)}>{m.org_setup_set_up()}</button>
          {:else}
            <a class="btn-secondary" aria-label={m.org_setup_do({ step: STEP_TEXT[s.step].label() })} href={thref(slug, STEP_PAGE[s.step])}>{m.org_setup_set_up()}</a>
          {/if}
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</section>

{#if choosing}
  <SetupModelModal {slug} step={choosing} onclose={() => (choosing = null)} onchosen={() => { choosing = null; void load(); }} />
{/if}
