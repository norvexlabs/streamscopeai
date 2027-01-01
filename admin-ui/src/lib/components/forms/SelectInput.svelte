<script lang="ts" generics="T extends string | number | null = string">
  // The console's one select — every form, filter-bar and header select goes
  // through it (`lint-form-controls.sh` refuses a `<select>` anywhere else).
  // A native <select> opens the OPERATING SYSTEM's popup, which no stylesheet
  // reaches in every browser: this component keeps the native element as the
  // source of truth and draws the closed control and the open list itself, in
  // the theme's tokens.
  //
  // How it holds together (keep each when changing it):
  // - The native <select> stays in the page, transparent, over the drawn
  //   control, with no pointer events: it carries `bind:value`, the caller's
  //   attributes (`onchange`, `id`, `aria-label`, `disabled`, `data-testid`…),
  //   the keyboard focus, the label association and the accessible combobox —
  //   so a screen reader, a `<label for>` and a test's `select_option` meet a
  //   real select. Its own popup is never opened: the keys that would open it
  //   open the drawn list instead (`onkeydown`), and no pointer reaches it.
  // - A pick writes `selectedIndex` and dispatches `input` then `change`, as
  //   the browser does, so `bind:value` (typed values included: Svelte reads
  //   the option's own value) and the caller's `onchange` run as for a native
  //   pick.
  // - The drawn list is read from the native options (a MutationObserver keeps
  //   it current), so callers pass plain <option>/<optgroup> markup.
  // - The list opens in the top layer (`popover`), placed by the control's
  //   rect: no `overflow` ancestor (a modal, a table) clips it.
  // - The drawn list is a named `listbox` of `option`s. What the keys do in it
  //   is said in a live region (`announce`), not by ARIA on the native select:
  //   the browser states a select's `aria-expanded` from its own popup, which
  //   never opens, and an `aria-activedescendant` on a combobox stated as
  //   collapsed is not reliably read. The keys never move the native
  //   selection: it is the bound value, and it changes at the pick alone.
  // - A `<label>` around the component would take the open list into the
  //   select's name; the select holds its name in `aria-label` meanwhile. The
  //   list has its name only while open: closed, the select alone answers to it.
  //
  // `fluid` (default) fills the container width — right for form fields and
  // FilterField columns. `fluid={false}` sizes to the widest option, as a
  // native select does. `variant="bare"` drops the border and background, for
  // a select set in header chrome.
  import type { HTMLSelectAttributes } from 'svelte/elements';
  import type { Snippet } from 'svelte';
  import { onMount, tick } from 'svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { optionSpoken, sectionsOf, type SelectOption, type SelectRow } from '#lib/selectList.js';

  interface Props extends Omit<HTMLSelectAttributes, 'value' | 'children' | 'multiple' | 'size'> {
    /** Two-way bound selected value. */
    value?: T;
    /** Fill the container width. Default true; false sizes to the widest option. */
    fluid?: boolean;
    /** `field` (default): bordered form control. `bare`: no border or background. */
    variant?: 'field' | 'bare';
    /** What the closed control shows in place of the chosen option's label,
     *  where there is no room for it. With `fluid={false}`. */
    brief?: string;
    /** A choice stored at once, for a select that stands alone (`<ToggleSetting
     *  save>` is the same for a yes or no). It reports its own failure and answers
     *  whether the choice was stored; until then the select is locked, and a
     *  refused choice goes back to what is stored. */
    save?: (next: T) => Promise<boolean>;
    /** The <option> elements. */
    children: Snippet;
  }

  let {
    value = $bindable(),
    class: cls = '',
    fluid = true,
    variant = 'field',
    brief,
    save,
    children,
    onkeydown: callerKeydown,
    onblur: callerBlur,
    ...rest
  }: Props = $props();

  const uid = $props.id();
  /** The choice being stored (`save`), shown until it is answered. */
  let sent = $state<{ value: T } | null>(null);
  async function choose(next: T): Promise<void> {
    if (!save) {
      value = next;
      return;
    }
    const focused = document.activeElement === native;
    sent = { value: next };
    try {
      if (await save(next)) value = next;
    } finally {
      sent = null;
      // A select that is locked loses the focus: it goes back where the person left it.
      if (focused) void tick().then(() => document.activeElement === document.body && native?.focus({ preventScroll: true }));
    }
  }
  let native = $state<HTMLSelectElement | null>(null);
  let control = $state<HTMLDivElement | null>(null);
  let list = $state<HTMLDivElement | null>(null);
  let rows = $state<SelectRow[]>([]);
  let selectedIndex = $state(-1);
  let disabled = $state(false);
  let open = $state(false);
  let active = $state(-1);
  /** What the live region says. */
  let spoken = $state('');
  /** The select's name, read as the list opens. */
  let name = $state('');
  /** The select's name comes from a `<label>` around the component. */
  let wrapped = $state(false);

  const shown = $derived.by(() => {
    const row = rows.find((r) => r.kind === 'option' && r.index === selectedIndex);
    return row?.label ?? '';
  });
  const widths = $derived(fluid ? [] : rows.filter((r) => r.kind === 'option').map((r) => r.label));

  function read(): void {
    const el = native;
    if (!el) return;
    const next: SelectRow[] = [];
    for (const child of Array.from(el.children)) {
      if (child instanceof HTMLOptGroupElement) {
        next.push({ kind: 'group', label: child.label });
        for (const o of Array.from(child.children)) {
          if (o instanceof HTMLOptionElement) next.push(optionRow(o, o.disabled || child.disabled, child.label));
        }
      } else if (child instanceof HTMLOptionElement) {
        next.push(optionRow(child, child.disabled));
      }
    }
    rows = next;
    selectedIndex = el.selectedIndex;
    // Disabled on its own or by a disabled `<fieldset>` around it; a list open
    // when the select turns disabled (a form saving) closes.
    disabled = el.matches(':disabled');
    if (disabled) hide();
  }

  function optionRow(o: HTMLOptionElement, off: boolean, group = ''): SelectRow {
    return { kind: 'option', index: o.index, label: o.label || o.text, disabled: off, title: o.title, group };
  }

  onMount(() => {
    read();
    if (!native) return;
    const observer = new MutationObserver(read);
    observer.observe(native, { childList: true, subtree: true, attributes: true, characterData: true });
    return () => observer.disconnect();
  });

  // A value set from outside (the binding, a reset) moves the native select
  // without an event: re-read it once the binding has written the DOM.
  $effect(() => {
    void value;
    void sent;
    queueMicrotask(read);
  });

  const enabledIndexes = $derived(
    rows.flatMap((r) => (r.kind === 'option' && !r.disabled ? [r.index] : []))
  );

  const sections = $derived(sectionsOf(rows));

  function readName(): void {
    if (!native) return;
    const label = native.labels?.[0];
    wrapped = !!label?.contains(native) && !rest['aria-label'] && !rest['aria-labelledby'];
    const copy = label?.cloneNode(true);
    if (copy instanceof HTMLElement) for (const own of copy.querySelectorAll('.ss')) own.remove();
    name = rest['aria-label'] || (copy?.textContent ?? '').replace(/\s+/g, ' ').trim() || rest.title || '';
  }

  /** Says the option the keys are on; `from` is the one they left, -1 as the list opens. */
  function announce(from: number): void {
    const option = optionSpoken(rows, active, from, selectedIndex, {
      position: (position, count) => m.select_option_position({ position, count }),
      selected: m.select_option_selected()
    });
    spoken = from < 0 ? [m.select_list_open(), option].filter(Boolean).join(', ') : option;
  }
  function announceClosed(): void {
    spoken = [m.select_list_closed(), shown].filter(Boolean).join(', ');
  }

  function place(): void {
    if (!control || !list) return;
    const r = control.getBoundingClientRect();
    const below = window.innerHeight - r.bottom;
    const height = Math.min(list.scrollHeight, 288);
    const up = below < height + 8 && r.top > below;
    list.style.minWidth = `${r.width}px`;
    list.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - list.offsetWidth - 8))}px`;
    list.style.top = up ? `${Math.max(8, r.top - height - 4)}px` : `${r.bottom + 4}px`;
    // Never past the viewport: the list scrolls within the room it gets.
    list.style.maxHeight = `${Math.max(96, Math.min(288, (up ? r.top : below) - 12))}px`;
  }

  function show(): void {
    if (open || !list) return;
    // Read first: an enclosing `<fieldset>` turned disabled is seen here.
    read();
    if (disabled) return;
    active = enabledIndexes.includes(selectedIndex) ? selectedIndex : (enabledIndexes[0] ?? -1);
    readName();
    list.showPopover();
    open = true;
    announce(-1);
    place();
    scrollActive();
  }

  function hide(): void {
    if (!open || !list) return;
    list.hidePopover();
    open = false;
    spoken = '';
  }

  // `focus`: give the native select the focus back — not after a touch, where
  // focusing it opens the platform's own picker over the drawn list (iOS).
  function pick(index: number, focus = true): void {
    const el = native;
    hide();
    // What the last keys said is stale once the value moves, the list closed or not.
    spoken = '';
    if (!el || index < 0 || el.matches(':disabled')) return;
    if (focus) el.focus({ preventScroll: true });
    // Typeahead on the closed list steps on from the option it picked.
    active = index;
    if (index === el.selectedIndex) return;
    el.selectedIndex = index;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    read();
  }

  function moveTo(index: number): void {
    const from = active;
    active = index;
    announce(from);
    scrollActive();
  }

  function move(step: number): void {
    if (enabledIndexes.length === 0) return;
    const at = enabledIndexes.indexOf(active);
    const next = at < 0 ? 0 : Math.min(enabledIndexes.length - 1, Math.max(0, at + step));
    moveTo(enabledIndexes[next]);
  }

  function scrollActive(): void {
    queueMicrotask(() => list?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: 'nearest' }));
  }

  let typed = '';
  let typedAt = 0;
  /** A search is under way: a key typed in the last 700 ms. */
  function searching(): boolean {
    return typed !== '' && Date.now() - typedAt <= 700;
  }
  function typeahead(key: string): void {
    const now = Date.now();
    typed = now - typedAt > 700 ? key : typed + key;
    typedAt = now;
    // One letter typed again steps to the next label starting with it, as a
    // native select does; anything else searches from the top.
    const cycling = typed.length > 1 && [...typed].every((c) => c === typed[0]);
    const q = (cycling ? typed[0] : typed).toLowerCase();
    const matches = rows.filter(
      (r) => r.kind === 'option' && !r.disabled && r.label.trim().toLowerCase().startsWith(q)
    );
    const hit = cycling
      ? (matches.find((r) => r.kind === 'option' && r.index > active) ?? matches[0])
      : matches[0];
    if (hit && hit.kind === 'option') {
      if (open) {
        moveTo(hit.index);
      } else {
        pick(hit.index);
      }
    }
  }

  function onkeydown(e: KeyboardEvent & { currentTarget: EventTarget & HTMLSelectElement }): void {
    callerKeydown?.(e);
    if (e.defaultPrevented) return;
    const opening = e.key === ' ' || e.key === 'Enter' || e.key === 'F4' || e.key === 'ArrowDown' || e.key === 'ArrowUp';
    if (!open) {
      // A space inside a search is part of it, the list closed as well.
      if (e.key === ' ' && searching()) {
        e.preventDefault();
        typeahead(' ');
      } else if (opening) {
        e.preventDefault();
        show();
      } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        typeahead(e.key);
      }
      return;
    }
    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault();
        move(1);
        break;
      case 'ArrowUp':
        e.preventDefault();
        move(-1);
        break;
      case 'Home':
      case 'PageUp':
        e.preventDefault();
        move(-enabledIndexes.length);
        break;
      case 'End':
      case 'PageDown':
        e.preventDefault();
        move(enabledIndexes.length);
        break;
      // A key the open list takes is the list's alone: an enclosing modal or
      // dialog never sees it (an Escape closes the list, not the modal; an
      // Enter picks the option, it confirms nothing), as a native popup's
      // keys never reached the page.
      case ' ':
        // A space inside a search is part of it ("last 7"), as on a native select.
        e.preventDefault();
        e.stopPropagation();
        if (searching()) typeahead(' ');
        else {
          pick(active);
          announceClosed();
        }
        break;
      case 'Enter':
        e.preventDefault();
        e.stopPropagation();
        pick(active);
        announceClosed();
        break;
      case 'Escape':
        e.preventDefault();
        e.stopPropagation();
        hide();
        announceClosed();
        break;
      case 'Tab':
        hide();
        break;
      default:
        if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
          e.preventDefault();
          typeahead(e.key);
        }
    }
  }

  // A mouse opens the list on press, as a native select does; a touch or a
  // pen on release (`click`), so a swipe that starts on the control scrolls
  // the page instead of opening it.
  // The press is not cancelled: the control's `mousedown` handler keeps the
  // focus where it is (cancelling `pointerdown` would suppress that
  // `mousedown`, and Firefox would then move the focus off the select, whose
  // blur closes the list again).
  // The pointer that pressed the control: the click that follows a tap is
  // reported as a mouse click by WebKit, so the press decides.
  let pressedBy = '';
  // The same for an option: a tapped option never focuses the native select.
  let optionPressedBy = '';
  function onControlDown(e: PointerEvent): void {
    pressedBy = e.pointerType;
    if (e.pointerType !== 'mouse' || e.button !== 0 || disabled) return;
    toggleFromPointer(true);
  }
  function onControlClick(e: MouseEvent): void {
    // A click inside an enclosing `<label>` would activate its control — the
    // native select — focusing it: on iOS that opens the platform's picker,
    // and WebKit's activation click closes the drawn list again.
    e.preventDefault();
    if (disabled || pressedBy === 'mouse' || pressedBy === '') return;
    pressedBy = '';
    toggleFromPointer(false);
  }
  // `focus`: a mouse focuses the native select, which keeps the keyboard on
  // it; a touch does not — on iOS that would open its own picker as well.
  function toggleFromPointer(focus: boolean): void {
    if (focus) native?.focus({ preventScroll: true });
    if (open) hide();
    else show();
  }

  function onWindowDown(e: PointerEvent): void {
    if (!open || !(e.target instanceof Node)) return;
    if (list?.contains(e.target) || control?.contains(e.target)) return;
    hide();
  }

  function onScroll(e: Event): void {
    if (!open) return;
    if (e.target instanceof Node && list?.contains(e.target)) return;
    place();
  }
</script>

{#snippet option(row: SelectOption)}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_interactive_supports_focus -->
  <div
    role="option"
    aria-selected={row.index === selectedIndex}
    aria-disabled={row.disabled || undefined}
    class={['ss-option', { selected: row.index === selectedIndex, active: row.index === active, disabled: row.disabled }]}
    data-index={row.index}
    title={row.title || undefined}
    onpointerenter={() => !row.disabled && (active = row.index)}
    onpointerdown={(e) => (optionPressedBy = e.pointerType)}
    onclick={(e) => {
      // The list sits inside an enclosing `<label>` too: its activation
      // would focus the native select (`onControlClick`).
      e.preventDefault();
      if (!row.disabled) pick(row.index, optionPressedBy === 'mouse');
    }}
  >
    <span class="ss-label">{row.label}</span>
    {#if row.index === selectedIndex}
      <Icon name="check" size="xs" color="var(--accent)" />
    {/if}
  </div>
{/snippet}

<svelte:window onpointerdown={onWindowDown} onresize={() => open && place()} onscrollcapture={onScroll} />

<div class={['ss', fluid ? 'w-full' : 'inline-grid', cls, { bare: variant === 'bare', off: disabled }]}>
  <!-- svelte-ignore a11y_no_static_element_interactions, a11y_click_events_have_key_events -->
  <div
    bind:this={control}
    class={['ss-control', { open }]}
    aria-hidden="true"
    title={rest.title ?? undefined}
    onpointerdown={onControlDown}
    onclick={onControlClick}
    onmousedown={(e) => e.preventDefault()}
  >
    {#if fluid}
      <span class="ss-value">{shown}</span>
    {:else if brief}
      <span class="ss-value">{brief}</span>
    {:else}
      <span class="ss-sizer">
        <span class="ss-value">{shown}</span>
        {#each widths as w, i (i)}<span class="ss-ghost">{w}</span>{/each}
      </span>
    {/if}
    <Icon name="chevronDown" size="xs" color="currentColor" class="ss-chevron" />
  </div>
  <select
    bind:this={native}
    bind:value={() => (sent ? sent.value : value), (next) => void choose(next as T)}
    class="ss-native"
    {...rest}
    disabled={rest.disabled || sent !== null}
    aria-label={wrapped && (open || spoken) ? name : rest['aria-label']}
    {onkeydown}
    onblur={(e) => {
      hide();
      spoken = '';
      callerBlur?.(e);
    }}
  >
    {@render children()}
  </select>
  <span role="status" class="sr-only">{spoken}</span>
  <!-- svelte-ignore a11y_interactive_supports_focus -->
  <div
    bind:this={list}
    id="{uid}-list"
    class="ss-list"
    popover="manual"
    role="listbox"
    aria-label={open && name ? name : undefined}
    aria-labelledby={open ? rest['aria-labelledby'] : undefined}
    onmousedown={(e) => e.preventDefault()}
  >
    {#each sections as section, i (i)}
      {#if section.group}
        <div role="group" aria-labelledby="{uid}-group-{i}">
          <div id="{uid}-group-{i}" class="ss-group" role="presentation">{section.group}</div>
          {#each section.options as row (row.index)}{@render option(row)}{/each}
        </div>
      {:else}
        {#each section.options as row (row.index)}{@render option(row)}{/each}
      {/if}
    {/each}
  </div>
</div>

<style>
  .ss {
    position: relative;
    min-width: 0;
  }
  /* The control's text size, in the components layer: a caller's size class
     (`class="text-xs"`, a Tailwind utility, in the later utilities layer) wins
     over it — an unlayered rule would win over every utility. */
  @layer components {
    :where(.ss) {
      font-size: 0.875rem;
      /* The drawn control and list are plain elements, which inherit what a
         native <select> does not: an enclosing caption style (an `uppercase
         tracking-wider` label) must not reach the values shown. */
      text-transform: none;
      letter-spacing: normal;
    }
  }
  .ss-control {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
    height: var(--control-h);
    padding: 0 0.625rem;
    background: var(--bg-primary);
    border: 1px solid var(--border);
    border-radius: 0.5rem;
    color: var(--text-primary);
    font-size: inherit;
    cursor: pointer;
    user-select: none;
    transition: border-color 0.15s;
  }
  .ss-control:hover,
  .ss-control.open {
    border-color: var(--accent);
  }
  .ss:has(.ss-native:focus-visible) .ss-control {
    border-color: var(--accent);
    outline: 2px solid var(--focus-ring);
    outline-offset: 1px;
  }
  .bare .ss-control {
    padding: 0;
    background: transparent;
    border-color: transparent;
    font-weight: 500;
  }
  .bare .ss-control:hover,
  .bare .ss-control.open {
    border-color: transparent;
    color: var(--accent);
  }
  /* Disabled on its own or by an enclosing `<fieldset>`: drawn from the native
     select's own state, so a fieldset turning disabled shows at once. */
  .off .ss-control,
  .ss:has(.ss-native:disabled) .ss-control {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .off .ss-control:hover,
  .ss:has(.ss-native:disabled) .ss-control:hover {
    border-color: var(--border);
  }
  .ss-value {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
  }
  .ss-sizer {
    display: inline-grid;
    min-width: 0;
  }
  .ss-sizer > * {
    grid-area: 1 / 1;
  }
  .ss-ghost {
    visibility: hidden;
    height: 0;
    white-space: nowrap;
  }
  .ss-control :global(.ss-chevron) {
    flex: none;
    color: var(--text-secondary);
  }
  /* The native select sits over the drawn control, invisible and without
     pointer events: it holds focus, value and the accessible role, never its
     own popup. */
  .ss-native {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    opacity: 0;
    pointer-events: none;
    appearance: none;
  }
  .ss-list {
    position: fixed;
    inset: auto;
    margin: 0;
    max-height: 18rem;
    max-width: min(32rem, calc(100vw - 1rem));
    overflow-y: auto;
    padding: 0.25rem;
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: 0.5rem;
    box-shadow: var(--shadow-pop);
    color: var(--text-primary);
    /* It is a child of the control's wrapper: the caller's size reaches it. */
    font-size: inherit;
  }
  .ss-group {
    padding: 0.5rem 0.5rem 0.25rem;
    color: var(--text-secondary);
    font-size: 0.625rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .ss-option {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    padding: 0.375rem 0.5rem;
    border-radius: 0.375rem;
    cursor: pointer;
    white-space: nowrap;
  }
  .ss-option.active {
    background: var(--bg-hover);
  }
  .ss-option.selected .ss-label {
    color: var(--accent);
    font-weight: 500;
  }
  .ss-option.disabled {
    opacity: 0.45;
    cursor: default;
  }
  .ss-label {
    overflow: hidden;
    text-overflow: ellipsis;
  }
</style>
