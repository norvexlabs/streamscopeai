import { fail, redirect } from '@sveltejs/kit';
import { extractError } from '#lib/server-errors.js';
import { m } from '#lib/paraglide/messages.js';
import type { Actions, PageServerLoad } from './$types';
import { checkSetupNeeded } from '#lib/server/tenant-auth.js';
import { openSession } from '#lib/server/session-cookies.js';
import { adminFetch } from '#lib/server/admin-fetch.js';

const ADMIN_API_URL = process.env.ADMIN_API_URL || 'http://localhost:9090';

export const load: PageServerLoad = async () => {
  const needsSetup = await checkSetupNeeded();
  if (!needsSetup) {
    redirect(303, '/login/system');
  }
  return { needsSetup: true };
};

export const actions: Actions = {
  default: async ({ request, cookies }) => {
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
      const res = await adminFetch(`${ADMIN_API_URL}/api/v1/auth/setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        if (body.error?.code === 'setup_already_completed') {
          redirect(303, '/login/system');
        }
        return fail(res.status, { error: extractError(body, m.setup_err_failed()), email });
      }

      // Setup always makes the platform's own tenant.
      openSession(cookies, 'admin', 'system', await res.json());
    } catch (e) {
      if (e && typeof e === 'object' && 'status' in e) throw e;
      return fail(500, { error: m.account_err_unreachable(), email });
    }

    redirect(303, '/t/system/');
  },
};
