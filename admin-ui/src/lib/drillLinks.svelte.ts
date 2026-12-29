// A dashboard figure's link: its `drill_down` (built by the API beside the
// figure's SQL) with the header selector's workspace scope — the scope the
// dashboard's own request carried. The one way a dashboard links a figure
// (`lint-deeplinks.sh` refuses a hand-built one).

import { consoleScope, dashboardWorkspaceParam } from '#lib/scope.svelte.js';
import { drillTargetHref, type DrillDown } from '#lib/deeplinks.js';
import type { CallSort } from '#lib/callList.js';
import { m } from '#lib/paraglide/messages.js';

export type { DrillDown };

/** The tenant-relative link of a figure; scope it with `thref`. */
export function drillHref(drill: DrillDown): string {
  return drillTargetHref(drill, dashboardWorkspaceParam(consoleScope.workspace));
}

/** `drillHref` of a figure that may have no drill (no key to filter on). */
export function drillLink(drill: DrillDown | null | undefined): string | undefined {
  return drill ? drillHref(drill) : undefined;
}

/** The link of a row in a calls list: the rows behind its headline figure — the
 *  failed calls when the list is ordered by errors, else every call. */
export function callLink(
  row: { drill_down?: DrillDown | null; errors_drill_down?: DrillDown | null },
  sort: CallSort,
  name: string,
): { href: string | undefined; title: string } {
  const failed = sort === 'errors' ? row.errors_drill_down : null;
  return {
    href: drillLink(failed ?? row.drill_down),
    title: failed ? m.drill_view_failed_calls({ name }) : m.drill_view_calls({ name }),
  };
}
