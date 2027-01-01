<script lang="ts">
  // One skill, read before it is decided on: its files, what deserves a look,
  // what changed against the approved version, and the two answers.
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import { untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatBytes, formatDate } from '#lib/formatters.js';
  import { SKILL_FACTS, comparedWith, isSingleFile, orderedFacts, sourceLabel, versionLabel } from '#lib/skills.js';
  import { toast } from '#lib/toast.svelte.js';
  import Modal from '#lib/components/Modal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import ApproveControls from './ApproveControls.svelte';

  type Skill = components['schemas']['LibrarySkill'];
  type Review = components['schemas']['SkillReview'];
  type FileText = components['schemas']['SkillFileText'];

  interface Props {
    skill: Skill;
    onclose: () => void;
    /** Absent: the dialog only shows the files, and the caller's own form decides. */
    onchanged?: () => void;
    /** Take the skill out of the library: the caller asks first. */
    onremove?: () => void;
    /** The version to compare with, for a skill the library does not list. */
    compare?: string;
    /** The version to open on; the newest when absent. */
    version?: string;
  }
  let { skill: given, onclose, onchanged, onremove, compare, version }: Props = $props();

  let skill = $state(untrack(() => given));
  let versionId = $state(untrack(() => version ?? given.versions[0]?.id ?? ''));
  let review = $state<Review | null>(null);
  let failure = $state<{ title: string; error: string } | null>(null);
  let path = $state('');
  let file = $state<FileText | null>(null);
  let fileError = $state('');

  let approving = $state(false);
  let actionError = $state('');

  const facts = $derived(orderedFacts(review?.files.flatMap((f) => f.facts) ?? []));
  const comparison = (version: string, count: number) =>
    count === 0
      ? m.skills_against_none({ version })
      : count === 1
        ? m.skills_against_one({ version })
        : m.skills_against_other({ version, count });
  const CHANGE_LABEL: Record<Review['changes'][number]['change'], string> = {
    added: m.skills_change_added(),
    changed: m.skills_change_changed(),
    removed: m.skills_change_removed(),
  };
  const changed = $derived(new Map(review?.changes.map((c) => [c.path, CHANGE_LABEL[c.change]]) ?? []));
  const against = $derived(skill.versions.find((v) => v.id === review?.against));

  // Only the latest read lands.
  let reads = 0;
  async function load(id: string) {
    const read = ++reads;
    review = null;
    file = null;
    path = '';
    failure = null;
    const wanted = skill.versions.find((v) => v.id === id);
    if (wanted && !wanted.fetched) {
      const { data, error } = await adminApi.POST('/api/v1/admin/skill-versions/{id}/actions/fetch', { params: { path: { id } } });
      if (read !== reads) return;
      if (error || !data) {
        failure = { title: m.skills_fetch_failed(), error: extractError(error) };
        return;
      }
      skill = { ...skill, versions: skill.versions.map((v) => (v.id === id ? data : v)) };
      onchanged?.();
    }
    const { data, error } = await adminApi.GET('/api/v1/admin/skill-versions/{id}', {
      params: { path: { id }, query: { against: compare ?? comparedWith(skill, id) ?? undefined } },
    });
    if (read !== reads) return;
    if (error || !data) {
      failure = { title: m.skills_skill_load_failed(), error: extractError(error) };
      return;
    }
    review = data;
    await open(data.files.some((f) => f.path === 'SKILL.md') ? 'SKILL.md' : (data.files[0]?.path ?? ''));
  }

  $effect(() => {
    const id = versionId;
    untrack(() => void load(id));
  });

  async function open(next: string) {
    const id = versionId;
    path = next;
    file = null;
    fileError = '';
    const { data, error } = await adminApi.GET('/api/v1/admin/skill-versions/{id}/file', {
      params: { path: { id }, query: { path: next } },
    });
    // Every version has a SKILL.md: a late one must not stand under another.
    if (path !== next || versionId !== id) return;
    if (error || !data) fileError = extractError(error);
    else file = data;
  }

  async function approve(profile: { id: string; name: string }, installed: boolean) {
    approving = true;
    actionError = '';
    const { error } = await adminApi.POST('/api/v1/admin/profiles/{id}/skills-mcp/actions/approve', {
      params: { path: { id: profile.id } },
      body: { kind: 'skill', version_id: versionId, installed },
    });
    approving = false;
    if (error) {
      actionError = extractError(error, m.skills_approve_failed());
      return;
    }
    toast.success(m.skills_approved_toast({ name: skill.name, profile: profile.name }));
    onchanged?.();
    onclose();
  }

  async function block() {
    if (!(await ask({ title: m.skills_block_title(), message: m.skills_block_body({ name: skill.name }), confirmLabel: m.common_block(), destructive: true }))) return;
    const { error } = await adminApi.POST('/api/v1/admin/skill-blocks', { body: { name: skill.name, reason: '' } });
    if (error) {
      toast.error(m.skills_skill_block_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.skills_blocked_toast({ name: skill.name }));
    onchanged?.();
    onclose();
  }
</script>

{#snippet actions()}
  <div class="flex items-end justify-between gap-4 flex-wrap">
    <div class="flex items-center gap-4">
      {#if onremove}<button type="button" onclick={onremove} class="text-sm text-(--error-text) hover:underline">{m.skills_remove_from_library()}</button>{/if}
      <button type="button" onclick={() => void block()} class="text-sm text-(--error-text) hover:underline">{m.skills_block_everywhere()}</button>
    </div>
    <ApproveControls
      installedIn={skill.approved_in.filter((a) => a.installed).map((a) => a.profile_id)}
      approvedIn={skill.approved_in.filter((a) => a.version_id === versionId).map((a) => a.profile_id)}
      approvedLabel={m.skills_version_approved()}
      availableOnly={isSingleFile(skill.name)}
      disabled={!review}
      {approving}
      onapprove={approve}
    />
  </div>
{/snippet}

<Modal open title={skill.name} {onclose} maxWidth="max-w-6xl" autoFocus="close-button" footer={onchanged ? actions : undefined}>
  <div class="space-y-4">
    <div class="flex items-end justify-between gap-4 flex-wrap">
      <div class="min-w-0">
        <p class="text-sm text-(--text-secondary)">{skill.description}</p>
        <p class="text-xs text-(--text-tertiary) mt-1">
          {skill.publisher ? `${skill.publisher} · ` : ''}
          {#if review?.version.source_url}
            <a href={review.version.source_url} target="_blank" rel="noopener noreferrer" class="text-(--accent) hover:underline">{skill.source}</a>
          {:else}{sourceLabel(skill)}{/if}
          · {skill.licence ? m.skills_licence({ name: skill.licence }) : m.skills_licence_none()}
        </p>
      </div>
      {#if skill.versions.length > 1}
        <FormField label={m.mcp_entry_version()} for="skill-version">
          <SelectInput id="skill-version" bind:value={versionId} fluid={false}>
            {#each skill.versions as v (v.id)}<option value={v.id}>{versionLabel(v)} · {formatDate(v.created_at)}</option>{/each}
          </SelectInput>
        </FormField>
      {/if}
    </div>

    {#if skill.approved_in.length > 0}
      <p class="text-xs text-(--text-secondary)">{m.skills_approved_in_sentence({ names: skill.approved_in.map((a) => a.profile_name).join(', ') })}</p>
    {/if}
    <FormError severity="warning" message={skill.warning} />

    {#if failure}
      <ReadFailure {...failure} onretry={() => void load(versionId)} />
    {:else if !review}
      <Skeleton variant="card" />
    {:else}
      <div>
        <h4 class="text-sm font-medium text-(--text-primary)">{m.skills_look()}</h4>
        {#if facts.length === 0}
          <p class="text-xs text-(--text-secondary) mt-1">{m.skills_plain()}</p>
        {:else}
          <ul class="mt-1 space-y-1">
            {#each facts as f (f)}
              <li class="text-xs text-(--text-secondary)"><RichText text={m.skills_fact_line({ label: SKILL_FACTS[f].label, means: SKILL_FACTS[f].means })} strongClass="font-medium text-(--text-primary)" /></li>
            {/each}
          </ul>
        {/if}
        {#if review.against}
          <p class="text-xs text-(--text-secondary) mt-2">
            {comparison(against ? versionLabel(against) : m.skills_against_approved(), review.changes.length)}
          </p>
        {/if}
      </div>

      <div class="grid md:grid-cols-[16rem_1fr] border border-(--border) rounded-lg overflow-hidden h-[42vh]">
        <ul class="overflow-y-auto border-r border-(--border) bg-(--bg-card) text-xs" aria-label={m.skills_files()}>
          {#each review.files as f (f.path)}
            <li>
              <button
                type="button"
                onclick={() => open(f.path)}
                aria-current={f.path === path}
                class="w-full text-left px-3 py-2 hover:bg-(--bg-elevated) {f.path === path ? 'bg-(--bg-elevated)' : ''}"
              >
                <span class="block font-mono break-all text-(--text-primary)">{f.path}</span>
                <span class="block text-(--text-tertiary)">
                  {[formatBytes(f.bytes), ...orderedFacts(f.facts).map((x) => SKILL_FACTS[x].label), changed.get(f.path)].filter(Boolean).join(' · ')}
                </span>
              </button>
            </li>
          {/each}
        </ul>
        <div class="overflow-auto p-3">
          {#if fileError}
            <ReadFailure title={m.skills_file_load_failed()} error={fileError} onretry={() => void open(path)} />
          {:else if !file}
            <Skeleton variant="row" />
          {:else if file.text === null || file.text === undefined}
            <p class="text-xs text-(--text-secondary)">{m.skills_not_text()}</p>
          {:else}
            <pre class="text-xs font-mono whitespace-pre-wrap wrap-break-word text-(--text-primary)">{file.text}</pre>
            {#if file.cut}<p class="text-xs text-(--warning-text) mt-2">{m.skills_file_cut()}</p>{/if}
          {/if}
        </div>
      </div>
    {/if}
    <FormError message={actionError} />
  </div>
</Modal>
