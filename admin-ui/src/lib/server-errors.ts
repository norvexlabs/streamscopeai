/**
 * What a refusal of the gateway says to a person.
 *
 * The gateway writes its messages in English and gives each a code. In English
 * its own words are shown: they can be more precise than the code. In another
 * language the code's sentence is shown where there is one.
 *
 * Invariant: a code is in this table only when the gateway gives it for one
 * reason, in every place that gives it. One that stands for several
 * (`validation_failed`, `user_not_found`), or that a family of refusals has by
 * default (`invalid_credentials`, `rate_limit_exceeded`), has no sentence here,
 * and its message stays as the gateway wrote it: a detail in English is worth
 * more than a sentence that hides it.
 */
import { m } from './paraglide/messages.js';
import { getLocale } from './paraglide/runtime.js';

const BY_CODE: Record<string, () => string> = {
  tenant_slug_taken: m.error_tenant_slug_taken,
  session_expired: m.error_session_expired,
  super_admin_required: m.error_super_admin_required,
  read_only_account: m.error_read_only_account,
  user_inactive: m.error_user_inactive,
  account_not_found: m.error_account_not_found,
  password_too_short: m.account_err_short,
  cannot_delete_self: m.error_cannot_delete_self,
  key_not_found: m.error_key_not_found,
  key_already_revoked: m.error_key_already_revoked,
  key_name_taken: m.error_key_name_taken,
  server_not_found: m.error_server_not_found,
  model_not_found: m.error_model_not_found,
  route_not_found: m.error_route_not_found,
  session_not_found: m.error_session_not_found,
  workspace_not_found: m.error_workspace_not_found,
  profile_name_taken: m.error_profile_name_taken,
  expert_not_found: m.error_expert_not_found,
  transform_not_found: m.error_transform_not_found,
  downstream_not_found: m.error_downstream_not_found,
  endpoint_not_found: m.error_endpoint_not_found,
  endpoint_url_taken: m.error_endpoint_url_taken,
  mcp_upstream_server_name_taken: m.error_mcp_upstream_server_name_taken,
  mcp_virtual_server_not_found: m.error_mcp_virtual_server_not_found,
  a2a_agent_not_found: m.error_a2a_agent_not_found,
  a2a_agent_slug_taken: m.error_a2a_agent_slug_taken,
  invite_not_found: m.error_invite_not_found,
  invite_expired: m.error_invite_expired,
  invite_already_used: m.error_invite_already_used,
  invite_unusable: m.error_invite_unusable,
  portal_page_hidden: m.error_portal_page_hidden,
  network_unreachable: m.error_network_unreachable,
};

/** The message of a refusal in the interface's language; empty when there is none. */
export function serverErrorText(code: unknown, message: unknown): string {
  const words = typeof message === 'string' && message.trim() ? message : '';
  if (words && getLocale() === 'en') return words;
  return typeof code === 'string' && Object.hasOwn(BY_CODE, code) ? BY_CODE[code]() : words;
}

/** The message of an error answer or a failed call.
 *
 * Handles multiple shapes defensively:
 *   - `{ error: { message: "..." } }` — admin-api ApiErrorResponse
 *   - `{ error: "..." }`              — string-valued error
 *   - `{ message: "..." }`            — raw ApiErrorBody
 *   - plain string                    — fallthrough
 */
export function extractError(err: unknown, fallback: string = m.common_unknown_error()): string {
  if (typeof err === 'string' && err.trim()) return err;
  if (err && typeof err === 'object') {
    const e = err as { error?: unknown; message?: string; code?: string };
    if (typeof e.error === 'object' && e.error) {
      const { code, message } = e.error as { code?: string; message?: string };
      const text = serverErrorText(code, message);
      // A code alone, in English, is no message.
      if (text && (message || getLocale() !== 'en')) return text;
    }
    if (typeof e.error === 'string' && e.error.trim()) return e.error;
    const text = serverErrorText(e.code, e.message);
    if (text && e.message) return text;
  }
  return fallback;
}
