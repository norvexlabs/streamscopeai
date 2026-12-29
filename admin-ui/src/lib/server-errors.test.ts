import { afterEach, describe, expect, it } from 'vitest';
import { overwriteGetLocale } from './paraglide/runtime.js';
import { extractError, serverErrorText } from './server-errors';

const refusal = (code: string, message?: string) => ({ error: { code, message } });

describe('extractError', () => {
  afterEach(() => overwriteGetLocale(() => 'en'));

  it('shows the words of the gateway in English', () => {
    expect(extractError(refusal('key_name_taken', 'the name "a" is taken'))).toBe('the name "a" is taken');
  });

  it('shows the sentence of the code in French', () => {
    overwriteGetLocale(() => 'fr');
    expect(extractError(refusal('key_name_taken', 'the name "a" is taken'))).toBe('Ce nom de clé est déjà utilisé.');
  });

  it('keeps the detail of a code that has many reasons, and of an unknown one', () => {
    overwriteGetLocale(() => 'fr');
    for (const code of [
      'validation_failed', 'permission_denied', 'constructor', 'from_a_newer_gateway',
      // Each of these is given for several reasons, some of which tell the person what to do.
      'user_not_found', 'user_email_taken', 'account_email_taken', 'last_admin_account', 'transform_name_taken',
      'tenant_not_found', 'downstream_name_taken', 'profile_not_found',
      'mcp_upstream_server_not_found', 'mcp_virtual_server_slug_taken', 'audit_record_not_found',
      // And these are the default of a whole status: 401, 429, 503.
      'invalid_credentials', 'rate_limit_exceeded', 'maintenance_in_progress',
    ]) {
      expect(extractError(refusal(code, 'weight must be 1 or more'))).toBe('weight must be 1 or more');
    }
  });

  it('reads every shape of an error, and falls back when it says nothing', () => {
    expect(extractError('plain')).toBe('plain');
    expect(extractError({ error: 'text' })).toBe('text');
    expect(extractError(new Error('thrown'))).toBe('thrown');
    for (const nothing of [null, undefined, '', ' ', {}, { error: {} }, refusal('key_name_taken'), { error: ' ' }]) {
      expect(extractError(nothing, 'fallback')).toBe('fallback');
    }
  });

  it('says nothing for a code without a sentence and without a message', () => {
    overwriteGetLocale(() => 'fr');
    expect(serverErrorText('validation_failed', undefined)).toBe('');
    expect(serverErrorText(undefined, undefined)).toBe('');
  });
});
