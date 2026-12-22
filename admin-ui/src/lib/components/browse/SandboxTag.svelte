<script lang="ts">
  // "Sandboxed · macOS": the session, or the run, was sent from a sandbox.
  import type { SessionRun } from '#lib/api-types.js';
  import { runSandbox } from '#lib/runOrigin.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { m } from '#lib/paraglide/messages.js';

  /** `href`: the run's requests, where the row itself offers no way to them. */
  let { run, href }: { run: SessionRun; href?: string } = $props();

  const sandbox = $derived(runSandbox(run.attestation));
</script>

{#snippet tag(sandbox: { os: string; tier: string })}
  <TagBadge color="teal" title={`${sandbox.tier}. ${m.audit_run_id({ id: run.run_id })}`}>{m.session_sandboxed({ os: sandbox.os })}</TagBadge>
{/snippet}

{#if sandbox && href}
  <a {href} class="relative z-10 flex hover:underline" aria-label="{m.session_sandboxed({ os: sandbox.os })}. {m.session_run_requests()}">{@render tag(sandbox)}</a>
{:else if sandbox}
  {@render tag(sandbox)}
{/if}
