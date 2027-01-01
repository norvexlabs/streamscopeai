<script lang="ts">
  // The latest notifications, each a link to where it is acted on: the
  // organisation's on its Dashboard, the platform's on the Platform Overview.
  import { m } from '#lib/paraglide/messages.js';
  import { formatShortAgo } from '#lib/formatters.js';
  import { notificationHref, type NotificationItem } from '#lib/notifications.js';
  import Panel from '#lib/components/dashboard/Panel.svelte';

  let { slug, items, loading, error, emptyMessage }: {
    slug: string;
    items: NotificationItem[];
    loading: boolean;
    error: string;
    emptyMessage: string;
  } = $props();

  const dot = (sev: number) => (sev >= 2 ? 'bg-(--error)' : sev === 1 ? 'bg-(--warning)' : 'bg-(--accent)');
  const severity = (sev: number) => (sev >= 2 ? m.dash_ov_sev_critical() : sev === 1 ? m.dash_ov_sev_warning() : m.dash_ov_sev_info());
</script>

<Panel
  title={m.dash_ov_notifications()}
  subtitle={m.dash_ov_notifications_sub()}
  flush
  loading={loading && items.length === 0}
  {error}
  empty={!loading && items.length === 0}
  {emptyMessage}
>
  <ul class="divide-y divide-(--border)" data-testid="notifications">
    {#each items as n (n.id)}
      <li>
        <a href={notificationHref(slug, n)} class="flex items-center gap-3 px-4 py-2 hover:bg-(--bg-elevated) transition-colors">
          <span class="w-2 h-2 rounded-full shrink-0 {dot(n.severity)}" title={severity(n.severity)}></span>
          <span class="text-xs text-(--text-secondary) tabular-nums w-16 shrink-0">{formatShortAgo(n.created_at)}</span>
          <span class="flex-1 min-w-0">
            <span class="block text-[13px] leading-5 text-(--text-primary) truncate">{n.title}</span>
            <span class="block text-[11px] leading-4 text-(--text-secondary) truncate">{n.summary}</span>
          </span>
        </a>
      </li>
    {/each}
  </ul>
</Panel>
