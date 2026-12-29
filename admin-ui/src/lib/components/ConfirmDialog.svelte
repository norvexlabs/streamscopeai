<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { fromAction } from 'svelte/attachments';
  import { focusTrap } from '#lib/actions/focusTrap.js';

  let {
    open,
    title = m.dialog_confirm(),
    message,
    confirmLabel = m.dialog_confirm(),
    cancelLabel = m.form_cancel(),
    destructive = false,
    /** If set, the user must type this exact string before the confirm button
     * becomes enabled. Use for high-blast-radius operations (delete tenant,
     * drop policy rule, force-purge audit). */
    requireText,
    option,
    optionChecked = $bindable(false),
    onconfirm,
    oncancel,
  }: {
    open: boolean;
    title?: string;
    message: string;
    confirmLabel?: string;
    cancelLabel?: string;
    destructive?: boolean;
    requireText?: string;
    /** If set, a checkbox with this label; the caller binds `optionChecked`,
     * sets it when it opens the dialog and reads it in `onconfirm`. */
    option?: string;
    optionChecked?: boolean;
    onconfirm: () => void;
    oncancel: () => void;
  } = $props();

  let typed = $state('');
  const requireOk = $derived(!requireText || typed === requireText);
  // The sentence around the text to type, which is shown as code.
  const [typeBefore, typeAfter = ''] = m.dialog_type_to_confirm({ text: '\u0000' }).split('\u0000');

  // Reset the typed buffer whenever the dialog reopens so a previous
  // attempt doesn't auto-arm the next confirmation.
  $effect(() => {
    if (open) typed = '';
  });

  function handleBackdropClick(e: MouseEvent) {
    if (e.target === e.currentTarget) oncancel();
  }
  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') oncancel();
    // Enter confirms from the typed-text field only. A focused button answers
    // Enter with its own click: Cancel, where the focus starts, must cancel.
    if (e.key === 'Enter' && requireText && requireOk && e.target instanceof HTMLInputElement && e.target.type !== 'checkbox') onconfirm();
  }
</script>

{#if open}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div
    class="fixed inset-0 bg-(--bg-scrim) z-60 flex items-center justify-center p-4"
    onclick={handleBackdropClick}
    onkeydown={handleKeydown}
  >
    <div
      class="bg-(--bg-secondary) border border-(--border) rounded-xl animate-dialog-in w-full max-w-sm p-6 space-y-4 shadow-(--shadow-pop)"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      tabindex="-1"
      {@attach fromAction(focusTrap, () => ({ autoFocus: requireText ? 'first-input' as const : 'close-button' as const }))}
    >
      <h3 class="text-base font-semibold text-(--text-primary)">{title}</h3>
      <p class="text-sm text-(--text-secondary)">{message}</p>
      {#if option}
        <label class="flex items-start gap-2 text-sm text-(--text-primary)">
          <input type="checkbox" data-testid="confirm-option" bind:checked={optionChecked} class="mt-0.5" />
          <span>{option}</span>
        </label>
      {/if}
      {#if requireText}
        <div class="space-y-1.5">
          <label for="confirm-typed" class="block text-xs text-(--text-secondary)">
            {typeBefore}<code class="font-mono text-(--text-primary)">{requireText}</code>{typeAfter}
          </label>
          <input
            id="confirm-typed"
            bind:value={typed}
            autocomplete="off"
            class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono"
          />
        </div>
      {/if}
      <div class="flex justify-end gap-2 pt-2">
        <button onclick={oncancel}
          class="px-4 py-1.5 text-sm rounded-lg border border-(--border) text-(--text-secondary) hover:text-(--text-primary) transition-colors">
          {cancelLabel}
        </button>
        <button data-testid="confirm-ok" onclick={onconfirm} disabled={!requireOk}
          class="px-4 py-1.5 text-sm rounded-lg font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed {destructive ? 'bg-(--error) hover:bg-(--error)/85 text-(--error-fg)' : 'bg-(--accent) hover:bg-(--accent-hover) text-(--accent-fg)'}">
          {confirmLabel}
        </button>
      </div>
    </div>
  </div>
{/if}
