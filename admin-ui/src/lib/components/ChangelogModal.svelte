<script lang="ts">
  import Modal from './Modal.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { renderMarkdown } from '#lib/markdown.js';
  import { m } from '#lib/paraglide/messages.js';

  const STORAGE_KEY = 'streamscope_last_seen_version';
  const APP_VERSION = __APP_VERSION__;

  let showModal = $state(false);
  let changelogContent = $state('');
  let gotItButton = $state<HTMLButtonElement>();

  // The server knows what this account has seen; the browser's note only saves the question.
  $effect(() => {
    const lastSeen = localStorage.getItem(STORAGE_KEY);
    if (lastSeen !== APP_VERSION) {
      loadChangelog();
    }
  });

  async function loadChangelog() {
    const { data } = await adminApi.GET('/api/v1/admin/changelog');
    if (data && !data.pending) {
      localStorage.setItem(STORAGE_KEY, APP_VERSION);
    } else if (data) {
      changelogContent = data.content ?? '';
      showModal = true;
    }
  }

  async function dismiss() {
    showModal = false;
    localStorage.setItem(STORAGE_KEY, APP_VERSION);
    // Best-effort server-side tracking — don't block on failure.
    await adminApi.POST('/api/v1/admin/changelog/actions/dismiss', {}).catch(() => {});
  }
</script>

<Modal
  open={showModal}
  title={m.changelog_title({ version: APP_VERSION })}
  onclose={dismiss}
  maxWidth="max-w-xl"
  autoFocus={gotItButton}
>
  <div class="changelog-content text-sm text-(--text-secondary) leading-relaxed">
    {@html renderMarkdown(changelogContent)}
  </div>
  {#snippet footer()}
    <div class="flex justify-end">
      <button
        bind:this={gotItButton}
        onclick={dismiss}
        class="btn-primary"
      >
        {m.changelog_got_it()}
      </button>
    </div>
  {/snippet}
</Modal>
