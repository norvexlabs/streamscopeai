<script lang="ts">
  // The member exceptions of a workspace, in the console and on the portal's Team
  // page: who, each limit that differs from the default, and which way.
  import type { Snippet } from 'svelte';
  import type { components } from '#lib/generated/api-types.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { LIMIT_METRICS, compareToDefault, effectiveCap, type LimitCaps } from '#lib/limits.js';
  import { m } from '#lib/paraglide/messages.js';

  type Exception = components['schemas']['MemberException'];

  interface Props {
    exceptions: Exception[];
    /** The workspace's default member limit. */
    defaults: LimitCaps;
    currency: string;
    emailOf: (userId: string) => string;
    error?: string;
    onretry: () => void;
    /** Why this reader cannot change one member's exception. */
    lockedFor?: (userId: string) => string | null;
    disabled?: boolean;
    onedit: (userId: string) => void;
    onremove: (userId: string) => void;
    emptyBody?: string;
    emptyAction?: Snippet;
  }
  let { exceptions, defaults, currency, emailOf, error = '', onretry, lockedFor = () => null, disabled = false, onedit, onremove, emptyBody, emptyAction }: Props = $props();

  const own = (e: Exception) => LIMIT_METRICS.flatMap(({ field, short, format }) => {
    const relation = compareToDefault(e.limits[field], defaults[field]);
    if (relation === 'inherits') return [];
    const say = (cap: number | null) => (cap == null ? m.limits_state_unlimited() : format(cap, currency));
    return [{ field, name: short(), relation, value: say(effectiveCap(e.limits[field], null)), was: say(defaults[field]) }];
  });

  const setBy = (e: Exception) => {
    if (!e.set_via) return null;
    const who = e.set_by_email ?? m.ws_an_administrator();
    return e.set_via === 'manager' ? m.ws_set_by_manager({ who }) : m.ws_set_by({ who });
  };
</script>

<ListCard {error} errorTitle={m.ws_exceptions_unread_title()} {onretry} empty={exceptions.length === 0} emptyTitle={m.portal_team_no_exceptions()} {emptyBody} {emptyAction} label={m.portal_team_exceptions()}>
  {#each exceptions as e (e.user_id)}
    {const locked = $derived(lockedFor(e.user_id))}
    <ListRow
      testid="exception-row"
      name={emailOf(e.user_id)}
      onopen={locked || disabled ? undefined : () => onedit(e.user_id)}
      description={locked ?? setBy(e)}
    >
      {#snippet badges()}
        {#if e.limits.budget_mode === 'alert_only'}<TagBadge color="amber">{m.limits_alert_only()}</TagBadge>{/if}
      {/snippet}
      {#snippet about()}
        <ul class="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-(--text-secondary)">
          {#each own(e) as limit (limit.field)}
            <li>
              {limit.name} <span class="tabular-nums text-(--text-primary)">{limit.value}</span>
              {#if limit.relation === 'raised'}<span class="text-(--text-primary)" title={m.ws_raised_help()}>▲ {m.limits_raised()}</span>
              {:else if limit.relation === 'lowered'}<span class="text-(--text-primary)" title={m.ws_lowered_help()}>▼ {m.limits_lowered()}</span>{/if}
              <span class="text-(--text-tertiary)">{m.limits_default_is({ value: limit.was })}</span>
            </li>
          {/each}
        </ul>
      {/snippet}
      {#snippet actions()}
        {#if !locked}
          <RowMenu name={emailOf(e.user_id)} actions={[
            { label: m.common_edit(), run: () => onedit(e.user_id), disabled },
            { label: m.common_remove(), run: () => onremove(e.user_id), danger: true, disabled },
          ]} />
        {/if}
      {/snippet}
    </ListRow>
  {/each}
</ListCard>
