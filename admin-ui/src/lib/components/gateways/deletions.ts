import { adminApi } from '#lib/api-client.js';
import { extractError, orphanedRoutesText, revokedKeysText, serverDeleteText } from '#lib/api-helpers.js';
import type { DownstreamProvider, ServerResponse } from '#lib/api-types.js';
import { ask } from '#lib/ask.svelte.js';
import { m } from '#lib/paraglide/messages.js';
import { toast } from '#lib/toast.svelte.js';
import { endpointsText, modelsText, routesText } from './names.js';

/**
 * Asks, then deletes a server with its models; of a pass-through, also its provider,
 * its overrides and its grants. The question says what the API answers to the same
 * delete, rolled back: what it names is what is lost. Answers whether it was deleted.
 */
export async function deleteServer(server: ServerResponse, name = server.name): Promise<boolean> {
  const failed = server.byok ? m.llm_passthrough_delete_failed() : m.llm_gw_server_delete_failed();
  const params = { path: { id: server.id } };
  const { data: preview, error: refused } = await adminApi.DELETE('/api/v1/admin/servers/{id}', { params: { ...params, query: { dry_run: true } } });
  if (refused || !preview) {
    toast.error(failed, { body: extractError(refused) });
    return false;
  }
  const lost = server.byok
    ? m.llm_passthrough_delete_confirm({
        name,
        overrides: preview.impact?.overrides_removed ?? 0,
        workspaces: preview.impact?.workspaces_ungranted ?? 0,
      })
    : m.llm_server_delete_ask({ name, endpoints: endpointsText(server.endpoint_count), models: modelsText(server.model_count) });
  const yes = await ask({
    title: server.byok ? m.llm_passthrough_delete_title() : m.llm_server_delete(),
    message: [lost, orphanedRoutesText(preview), keysText(preview)].filter(Boolean).join(' '),
    confirmLabel: m.common_delete(),
    destructive: true,
  });
  if (!yes) return false;
  const { data, error } = await adminApi.DELETE('/api/v1/admin/servers/{id}', { params });
  if (error) {
    toast.error(failed, { body: extractError(error) });
    return false;
  }
  const left = serverDeleteText(data);
  if (left.orphaned) toast.warning(m.llm_server_routes_orphaned(), left.text);
  else toast.success(server.byok ? m.llm_passthrough_deleted() : m.llm_server_deleted(), left.text);
  return true;
}

function keysText(preview: Parameters<typeof revokedKeysText>[0]): string {
  const keys = revokedKeysText(preview);
  return keys ? `${keys}.` : '';
}

/** The same for a downstream provider: its routes, the grants of the workspaces that
 *  use it, and the pass-through keys bound to it. */
export async function deleteProvider(provider: DownstreamProvider): Promise<boolean> {
  const params = { path: { id: provider.id } };
  const { data: preview, error: refused } = await adminApi.DELETE('/api/v1/admin/downstream-providers/{id}', { params: { ...params, query: { dry_run: true } } });
  if (refused || !preview) {
    toast.error(m.llm_provider_delete_failed(), { body: extractError(refused) });
    return false;
  }
  const workspaces = preview.impact?.workspaces_ungranted ?? 0;
  const yes = await ask({
    title: m.llm_provider_delete_title(),
    message: [
      m.llm_provider_delete_confirm({ name: provider.name, routes: routesText(provider.route_count) }),
      workspaces > 0 ? m.llm_provider_delete_workspaces({ count: workspaces }) : '',
      keysText(preview),
    ]
      .filter(Boolean)
      .join(' '),
    confirmLabel: m.common_delete(),
    destructive: true,
  });
  if (!yes) return false;
  const { data, error } = await adminApi.DELETE('/api/v1/admin/downstream-providers/{id}', { params });
  if (error) {
    toast.error(m.llm_provider_delete_failed(), { body: extractError(error) });
    return false;
  }
  toast.success(m.llm_provider_deleted(), revokedKeysText(data));
  return true;
}
