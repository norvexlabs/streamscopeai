/**
 * Automation-key (`ak-`) scope + key-kind vocabulary — the single place the UI
 * names them. Scope values mirror the console role words (`admin`/`read_only`)
 * plus the SYSTEM-tenant-only `super_admin` operator scope.
 */
import { m } from '#lib/paraglide/messages.js';

export function scopeLabel(scope: string | null | undefined): string {
  switch (scope) {
    case 'read_only':
      return m.common_read_only();
    case 'admin':
      return m.key_scope_admin();
    case 'super_admin':
      return m.key_scope_operator();
    default:
      return scope ?? '';
  }
}

/** Key-kind labels for the unified inventory (`GET /api/v1/admin/keys`). */
export function keyKindLabel(kind: string | null | undefined): string {
  switch (kind) {
    case 'sk':
      return m.key_kind_gateway();
    case 'vk':
      return m.key_kind_gateway_byok();
    case 'ak_admin':
      return m.key_kind_admin_automation();
    case 'ak_portal':
      return m.key_kind_portal_automation();
    default:
      return kind ?? '';
  }
}

/** Owner kinds of the unified inventory. */
export function ownerKindLabel(kind: string | null | undefined): string {
  switch (kind) {
    case 'service':
      return m.key_owner_service();
    case 'agent':
      return m.key_owner_agent();
    default:
      return m.key_owner_user();
  }
}

/** Who made a key, as the inventory states it: `null` when that was not
 *  recorded (a key made before it was). */
export function keyOriginLabel(
  mintedBy: string | null | undefined,
  device: string | null | undefined,
  makerEmail?: string | null,
): string {
  if (device) return m.key_made_by_cli({ device });
  switch (mintedBy) {
    case 'owner': return m.key_made_by_owner();
    case 'manager': return makerEmail ? m.key_made_by_manager({ email: makerEmail }) : m.key_made_by_a_manager();
    case 'admin': return makerEmail ? m.key_made_by_admin({ email: makerEmail }) : m.key_made_by_an_admin();
    case 'member': return makerEmail ? m.key_taken_by({ email: makerEmail }) : m.key_taken_by_a_member();
    default: return m.key_maker_unknown();
  }
}
