<script lang="ts">
  /** Quickstart — the setup with the `ssai` CLI, step by step. */
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import CodeSnippet from '#lib/components/CodeSnippet.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SandboxRunHelp from '#lib/components/portal/SandboxRunHelp.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import type { SandboxRules } from '#lib/quickstart.js';

  /** `rules`: the workspace's for a run, null while they are not known. */
  let { slug, rules }: { slug: string; rules: SandboxRules | null } = $props();

  const portalUrl = $derived(`${page.url.origin}/portal/t/${slug}`);
  const installSh = $derived(`curl -fsSL ${page.url.origin}/api/v1/cli/install.sh | sh`);
  const installPs = $derived(`irm ${page.url.origin}/api/v1/cli/install.ps1 | iex`);
  const ciRecipe = $derived(
    [
      `export STREAMSCOPE_URL=${portalUrl}`,
      `export STREAMSCOPE_AK=ak-…   # ${m.portal_qs_cli_ci_ak_comment()}`,
      'ssai provision --client opencode --yes',
    ].join('\n'),
  );

  // The install command shown first is the one of the machine in use, known in the browser alone.
  let os = $state<'unix' | 'freebsd' | 'windows'>('unix');
  onMount(() => {
    if (navigator.userAgent.includes('Windows')) os = 'windows';
    else if (navigator.userAgent.includes('FreeBSD')) os = 'freebsd';
  });
</script>

<div class="max-w-3xl" data-testid="cli-setup-panel">
  <p class="text-sm text-(--text-secondary)">
    <RichText text={m.portal_qs_cli_intro()} codeClass="font-mono text-(--text-primary)" />
  </p>

  <div class="step space-y-2">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_qs_cli_step_install()}</h2>
    <SegmentedControl label={m.portal_qs_cli_system()} options={[{ value: 'unix', label: 'macOS, Linux' }, { value: 'freebsd', label: 'FreeBSD' }, { value: 'windows', label: 'Windows' }]} bind:value={os} /> <!-- i18n-ok: names of systems -->
    {#if os !== 'windows'}
      <CodeSnippet body={installSh} format="shell" instructions={m.portal_qs_cli_install_instructions()} />
    {:else}
      <CodeSnippet body={installPs} format="shell" instructions={m.portal_qs_cli_install_windows_instructions()} />
    {/if}
  </div>

  <div class="step space-y-2">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_qs_cli_step_login()}</h2>
    <CodeSnippet body={`ssai login ${portalUrl}`} format="shell" instructions={m.portal_qs_cli_login_instructions()} />
  </div>

  <div class="step space-y-2">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_qs_cli_step_provision()}</h2>
    <CodeSnippet body={'ssai provision'} format="shell" instructions={m.portal_qs_cli_provision_instructions()} />
  </div>

  <div class="step space-y-2">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_qs_cli_step_run()}</h2>
    {#if os === 'windows'}
      <CodeSnippet body="ssai sandbox setup" format="shell" instructions={m.portal_qs_cli_sandbox_windows()} />
    {:else if os === 'freebsd'}
      <CodeSnippet body="sudo ssai sandbox setup" format="shell" instructions={m.portal_qs_cli_sandbox_freebsd()} />
    {/if}
    <CodeSnippet body={'ssai run <client>'} format="shell" instructions={m.portal_qs_cli_run_instructions()} />
    <SandboxRunHelp {rules} />
  </div>

  <div class="mt-6 space-y-2">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_qs_cli_step_ci()}</h2>
    <p class="text-xs text-(--text-secondary)">
      <RichText text={m.portal_qs_cli_ci()} />
    </p>
    <CodeSnippet body={ciRecipe} format="shell" />
  </div>
</div>

<style>
  .step { position: relative; margin-top: 1.25rem; padding: 0 0 0.25rem 1.5rem; border-left: 1px solid var(--border); }
  .step::before { content: ''; position: absolute; left: -5px; top: 0.35rem; width: 9px; height: 9px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 0 4px var(--bg-primary); }
</style>
