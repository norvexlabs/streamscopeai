/**
 * What the console's upstream Test button tells the administrator, read from
 * the `McpUpstreamTestResult` the gateway returns.
 *
 * The test calls the upstream with the administrator's own values only, so a
 * `needs_*` status is not a failure: the upstream waits for a value a user or
 * the client supplies on a real call. Each such status names the inputs it
 * waits for.
 */
import { m } from '#lib/paraglide/messages.js';
import type { components } from '../generated/api-types';

export type UpstreamTestResult = components['schemas']['McpUpstreamTestResult'];

/** `ok` reached the upstream; `pending` waits for someone else's value;
 *  `error` is a failure the administrator acts on. */
type UpstreamTestTone = 'ok' | 'pending' | 'error';

export interface UpstreamTestSummary {
  tone: UpstreamTestTone;
  text: string;
  /** Who acts next, and where; `null` when nothing is waiting. */
  next: string | null;
  /** `edit` when the fix is in this upstream's own settings. */
  fix: 'edit' | null;
}

function withDetail(text: string, error: string | null | undefined): string {
  return error ? m.mcp_test_detail({ text, error }) : `${text}.`;
}

export function upstreamTestSummary(r: UpstreamTestResult): UpstreamTestSummary {
  switch (r.status) {
    case 'ok':
      return {
        tone: 'ok',
        text: m.mcp_test_connected({
          tools: r.tools.length === 1 ? m.mcp_test_tools_one() : m.mcp_test_tools_other({ count: r.tools.length }),
          prompts: r.prompts.length === 1 ? m.mcp_test_prompts_one() : m.mcp_test_prompts_other({ count: r.prompts.length }),
          resources: r.resources.length === 1 ? m.mcp_test_resources_one() : m.mcp_test_resources_other({ count: r.resources.length }),
        }),
        next: null,
        fix: null,
      };
    case 'needs_user_value': {
      const ids = r.needs_user_input_ids.join(', ') || m.mcp_test_required_input();
      return {
        tone: 'pending',
        text: m.mcp_test_user_value({ names: ids }),
        next: m.mcp_test_user_value_next({ names: ids }),
        fix: null,
      };
    }
    case 'needs_client_value': {
      const ids = r.needs_client_input_ids.join(', ') || m.mcp_test_required_header();
      return {
        tone: 'pending',
        text: m.mcp_test_client_value({ names: ids }),
        next: m.mcp_test_client_value_next({ names: ids }),
        fix: null,
      };
    }
    case 'needs_user_sign_in':
      return {
        tone: 'pending',
        text: m.mcp_test_sign_in(),
        next: m.mcp_test_sign_in_next(),
        fix: null,
      };
    case 'unavailable':
      // An administrator value is missing, unreadable or no longer fits its
      // declaration: each is fixed in the upstream's own settings.
      return {
        tone: 'error',
        text: withDetail(m.mcp_test_unavailable(), r.error),
        next: m.mcp_test_unavailable_next(),
        fix: 'edit',
      };
    case 'redirected':
      return {
        tone: 'error',
        text: withDetail(m.mcp_test_redirected(), r.error),
        next: null,
        fix: null,
      };
    case 'http_error':
      return { tone: 'error', text: withDetail(m.mcp_test_http_error(), r.error), next: null, fix: null };
    case 'jsonrpc_error':
      return { tone: 'error', text: withDetail(m.mcp_test_jsonrpc_error(), r.error), next: null, fix: null };
    default:
      return { tone: 'error', text: withDetail(r.status, r.error), next: null, fix: null };
  }
}
