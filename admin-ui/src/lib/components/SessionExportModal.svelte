<script lang="ts">
  // The export choice of a session, on both planes: a level, then the
  // download. The plane says where the document is read (`fetchExport`) and
  // whether a full export carries the raw wire view; the API decides what each
  // level holds and whether the caller may export at all.
  import FormError from '#lib/components/forms/FormError.svelte';
  import type { Snippet } from 'svelte';
  import Modal from '#lib/components/Modal.svelte';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { DEFAULT_EXPORT_LEVEL, EXPORT_LEVELS, exportFileName, saveBlob, type ExportLevel } from '#lib/sessionExport.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    sessionId: string;
    /** Reads the export document at `level`. */
    fetchExport: (level: ExportLevel) => Promise<{ data?: Blob; error?: unknown }>;
    /** Whether a `full` export carries each event's raw wire view. */
    carriesRaw: boolean;
    onclose: () => void;
    /** What else can be done with the session here (the console's sends). */
    children?: Snippet;
  }

  let { sessionId, fetchExport, carriesRaw, onclose, children }: Props = $props();

  // The caller mounts this only while it is open, so each opening starts from
  // the safe default with no earlier failure shown.
  let level = $state<ExportLevel>(DEFAULT_EXPORT_LEVEL);
  let busy = $state(false);
  let error = $state('');

  const label = (l: ExportLevel) =>
    l === 'full' ? m.session_export_level_full() : l === 'redacted' ? m.session_export_level_redacted() : m.session_export_level_metadata();

  const note = (l: ExportLevel) =>
    l === 'full'
      ? carriesRaw
        ? m.session_export_note_full_raw()
        : m.session_export_note_full()
      : l === 'redacted'
        ? m.session_export_note_redacted()
        : m.session_export_note_metadata();

  /** The message a refusal of an export at `chosen` shows, by its code: a
   *  lower level is suggested only where one is left. */
  function refusal(err: unknown, chosen: ExportLevel): string {
    switch (extractErrorCode(err)) {
      case 'session_export_too_large':
        return chosen === 'metadata' ? m.session_export_err_too_large_metadata() : m.session_export_err_too_large();
      case 'session_export_busy':
        return m.session_export_err_busy();
      case 'portal_export_disabled':
        return m.session_export_err_disabled();
      default:
        return extractError(err, m.session_export_err_failed());
    }
  }

  async function download() {
    if (busy) return;
    busy = true;
    error = '';
    const chosen = level;
    try {
      const { data, error: err } = await fetchExport(chosen);
      if (err || data === undefined) {
        error = refusal(err, chosen);
        return;
      }
      saveBlob(data, exportFileName(sessionId, chosen));
      onclose();
    } catch (e: unknown) {
      error = extractError(e, m.session_export_err_failed());
    } finally {
      busy = false;
    }
  }

  function close() {
    if (!busy) onclose();
  }
</script>

<Modal open title={m.session_export_title()} onclose={close} maxWidth="max-w-lg">
  <div data-testid="session-export-modal" class="space-y-4">
    <p class="text-sm text-(--text-secondary)">{m.session_export_intro()}</p>
    <fieldset class="space-y-2" disabled={busy}>
      <legend class="sr-only">{m.session_export_level_legend()}</legend>
      {#each EXPORT_LEVELS as l (l)}
        <label
          class="flex items-start gap-3 rounded-lg border px-3 py-2.5 cursor-pointer transition-colors {level === l
            ? 'border-(--accent) bg-(--accent)/5'
            : 'border-(--border) hover:bg-(--bg-elevated)'}"
        >
          <input
            type="radio"
            name="session-export-level"
            value={l}
            bind:group={level}
            class="mt-0.5"
            data-testid="session-export-level-{l}"
          />
          <span class="min-w-0">
            <span class="block text-sm font-medium text-(--text-primary)">{label(l)}</span>
            <span class="block text-xs text-(--text-secondary)">{note(l)}</span>
          </span>
        </label>
      {/each}
    </fieldset>
    <FormError message={error} data-testid="session-export-error" />
    <div class="flex justify-end gap-2 pt-2">
      <button
        type="button"
        class="rounded-lg border border-(--border) px-3 py-2 text-sm text-(--text-secondary) hover:bg-(--bg-primary) disabled:opacity-50"
        onclick={close}
        disabled={busy}
      >
        {m.session_export_cancel()}
      </button>
      <button
        type="button"
        class="rounded-lg bg-(--accent) px-3 py-2 text-sm font-medium text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50"
        onclick={download}
        disabled={busy}
        data-testid="session-export-download"
      >
        {busy ? m.session_export_downloading() : m.session_export_download()}
      </button>
    </div>
    {@render children?.()}
  </div>
</Modal>
