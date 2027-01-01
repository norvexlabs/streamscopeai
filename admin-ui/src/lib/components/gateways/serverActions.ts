import { adminApi } from '#lib/api-client.js';
import { extractError } from '#lib/api-helpers.js';
import type { ServerResponse } from '#lib/api-types.js';
import { m } from '#lib/paraglide/messages.js';
import { toast } from '#lib/toast.svelte.js';
import type { LlmGateway } from './llmGateway.svelte.js';

/** Turns a server on or off. Off, no gateway gets it, and a pass-through is no longer
 *  offered to workspaces and members. */
export async function setServerEnabled(gateway: LlmGateway, server: ServerResponse, enabled: boolean): Promise<void> {
  const { data, error } = await adminApi.PATCH('/api/v1/admin/servers/{id}', { params: { path: { id: server.id } }, body: { enabled } });
  if (error || !data) {
    toast.error(enabled ? m.llm_gw_server_enable_failed() : m.llm_gw_server_disable_failed(), { body: extractError(error) });
    return;
  }
  gateway.serverSaved(data);
}

export async function setAutoSync(gateway: LlmGateway, server: ServerResponse, on: boolean): Promise<void> {
  const { data, error } = await adminApi.PATCH('/api/v1/admin/servers/{id}', { params: { path: { id: server.id } }, body: { auto_sync_enabled: on } });
  if (error || !data) {
    toast.error(m.llm_autosync_failed(), { body: extractError(error) });
    return;
  }
  gateway.serverSaved(data);
}

/** Makes the models of a server what it lists now: added, refreshed, removed. */
export async function syncNow(server: ServerResponse): Promise<boolean> {
  const { data, error } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/sync-now', { params: { path: { id: server.id } } });
  if (error || !data) {
    toast.error(m.llm_sync_failed(), { body: extractError(error) });
    return false;
  }
  // An endpoint that did not answer changed nothing: a sync that removed fewer models
  // than expected would look like a fault.
  const silent = data.endpoints.filter((e) => !e.answered).length;
  const parts = [
    data.added && m.llm_sync_added({ count: data.added }),
    data.refreshed && m.llm_sync_refreshed({ count: data.refreshed }),
    data.models_removed && m.llm_sync_removed({ count: data.models_removed }),
    data.routes_disabled && m.llm_sync_routes_disabled({ count: data.routes_disabled }),
    silent && (silent === 1 ? m.llm_sync_silent_one() : m.llm_sync_silent_other({ count: silent })),
  ].filter(Boolean);
  toast.success(m.llm_synced({ server: server.name }), parts.length ? parts.join(', ') : m.llm_sync_up_to_date());
  return true;
}
