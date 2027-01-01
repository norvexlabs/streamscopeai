<script lang="ts">
  // Add or edit one member's EXCEPTION — shared by the admin console and the
  // workspace manager's portal Team page. An exception replaces the workspace
  // default member limit per metric (higher or lower); each field left on
  // Inherit keeps the default, shown in its label. The host owns the API call
  // (each plane has its own endpoint) and receives the request body.
  import { untrack } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import type { components } from '#lib/generated/api-types.js';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import LimitSetFields from './LimitSetFields.svelte';
  import { LIMIT_METRICS, everyLimit, exceedsPool, isValidSet, type LimitCaps, type LimitSet } from '#lib/limits.js';

  type Exception = components['schemas']['MemberException'];

  interface DirtyForm {
    readonly dirty: boolean;
    readonly confirmOpen: boolean;
    markDirty: () => void;
    markClean: () => void;
    confirmDiscard: () => Promise<boolean>;
    acceptDiscard: () => void;
    rejectDiscard: () => void;
  }

  interface Props {
    open: boolean;
    form: DirtyForm;
    /** Members an exception can be added for. */
    members: { user_id: string; email: string }[];
    /** The member being edited; `null` = pick one (adding). */
    userId: string | null;
    /** Existing exceptions, to seed the fields when a member is picked. */
    exceptions: Exception[];
    /** What an inherited limit takes: the workspace's default member limit. */
    defaults: LimitCaps;
    /** The pool's caps, for the above-pool note. */
    pool: LimitCaps;
    currency: string;
    saving?: boolean;
    error?: string | null;
    onclose: () => void;
    onsave: (userId: string, limits: LimitSet) => void | Promise<void>;
  }

  let { open, form, members, userId, exceptions, defaults, pool, currency, saving = false, error = null, onclose, onsave }: Props = $props();

  let picked = $state('');
  let limits = $state<LimitSet>(everyLimit({ mode: 'inherit' }));
  let seeded = $state('');

  function seed(forUser: string) {
    const own = exceptions.find((x) => x.user_id === forUser);
    limits = own ? $state.snapshot(own.limits) : everyLimit({ mode: 'inherit' });
    seeded = JSON.stringify(limits);
    form.markClean();
  }

  // Each opening starts from its own member: the one being edited, or — when
  // adding — nobody, so the picker never opens on whoever was edited last.
  let wasOpen = false;
  $effect(() => {
    const isOpen = open;
    untrack(() => {
      if (isOpen && !wasOpen) {
        picked = userId ?? '';
        seed(picked);
      }
      wasOpen = isOpen;
    });
  });

  // When adding, picking a member seeds that member's existing exception: an
  // exception write is an upsert, so opening blank over one would wipe it.
  // Depends only on the pick — seeding reads the field states it writes, and
  // tracking them would re-seed (and wipe) on every keystroke.
  $effect(() => {
    if (!open || userId) return;
    const target = picked;
    untrack(() => seed(target));
  });

  $effect(() => {
    if (!open || !seeded) return;
    // Back to what was loaded is clean again — Cancel then asks nothing.
    if (JSON.stringify(limits) !== seeded) form.markDirty();
    else form.markClean();
  });

  // Any limit of this exception past the pool's: the pool still applies.
  const abovePool = $derived(LIMIT_METRICS.flatMap(({ field, short, format }) => {
    const cap = pool[field];
    return cap != null && exceedsPool(limits[field], cap) ? [`${short()} ${format(cap, currency)}`] : [];
  }).join(', '));

  const email = $derived(members.find((x) => x.user_id === (userId ?? picked))?.email ?? '');

  async function save() {
    const target = userId ?? picked;
    if (!target || !isValidSet(limits)) return;
    await onsave(target, $state.snapshot(limits));
  }
</script>

<FormModal
  {open}
  {form}
  {saving}
  {error}
  title={userId ? m.limits_exception_title_edit({ email }) : m.limits_exception_title_new()}
  saveLabel={userId ? m.common_save() : m.common_add()}
  saveDisabled={!(userId ?? picked) || !isValidSet(limits)}
  maxWidth="max-w-2xl"
  {onclose}
  onsave={save}
>
  {#if !userId}
    <FormField label={m.limits_member()} for="exception-member">
      <SelectInput id="exception-member" bind:value={picked}>
        <option value="" disabled>{m.limits_select_member()}</option>
        {#each members as mem (mem.user_id)}<option value={mem.user_id}>{mem.email}</option>{/each}
      </SelectInput>
    </FormField>
  {/if}
  <p class="text-xs text-(--text-secondary)">{m.limits_exception_replaces()}</p>
  <LimitSetFields bind:value={limits} scope="exception" {currency} inherited={defaults} />
  {#if abovePool}
    <Callout severity="info" title={m.limits_above_pool({ pool: abovePool })} />
  {/if}
</FormModal>
