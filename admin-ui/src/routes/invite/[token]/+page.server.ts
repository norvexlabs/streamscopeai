import { fail, redirect } from '@sveltejs/kit';
import { extractError } from '#lib/server-errors.js';
import { m } from '#lib/paraglide/messages.js';
import type { Actions, PageServerLoad } from './$types';
import { openSession } from '#lib/server/session-cookies.js';
import { adminFetch } from '#lib/server/admin-fetch.js';
import { extractErrorCode } from '#lib/api-helpers.js';
import { ADMIN_ADDRESS_REFUSED } from '#lib/oidc-login-errors.js';

const ADMIN_API_URL = process.env.ADMIN_API_URL || 'http://localhost:9090';

export const load: PageServerLoad = async ({ params }) => {
  // A used, expired or unknown invite is a 200 with `valid: false`. Any other
  // answer, or none, says nothing about the invite.
  try {
    const res = await adminFetch(`${ADMIN_API_URL}/api/v1/invites/${params.token}`);
    if (res.ok) return { invite: await res.json() };
    const body: unknown = await res.json().catch(() => null);
    return extractErrorCode(body) === ADMIN_ADDRESS_REFUSED ? { addressRefused: true } : { unavailable: true };
  } catch {
    return { unavailable: true };
  }
};

export const actions: Actions = {
  default: async ({ request, cookies, params }) => {
    const formData = await request.formData();
    const email = formData.get('email')?.toString() || '';
    const password = formData.get('password')?.toString() || '';
    const confirm = formData.get('confirm')?.toString() || '';

    if (!email || !password) {
      return fail(400, { error: m.account_err_email_password(), email });
    }

    if (password !== confirm) {
      return fail(400, { error: m.account_err_mismatch(), email });
    }

    try {
      const res = await adminFetch(`${ADMIN_API_URL}/api/v1/invites/${params.token}/accept`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        return fail(res.status, { error: extractError(body, m.invite_err_failed()), email });
      }

      const session = await res.json();
      const { tenant_slug } = session;
      openSession(cookies, 'admin', tenant_slug, session);

      redirect(303, `/t/${tenant_slug}/`);
    } catch (e) {
      if (e && typeof e === 'object' && 'status' in e) throw e;
      return fail(500, { error: m.account_err_unreachable(), email });
    }
  },
};
