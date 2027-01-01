import { fail, redirect } from '@sveltejs/kit';
import { extractError, extractErrorCode } from '#lib/api-helpers.js';
import { m } from '#lib/paraglide/messages.js';
import type { Actions, PageServerLoad } from './$types';
import { getTenantAuthInfo } from '#lib/server/tenant-auth.js';
import { adminServer } from '#lib/admin-server-client.js';
import { openSession } from '#lib/server/session-cookies.js';

export const load: PageServerLoad = async ({ params }) => {
  const info = await getTenantAuthInfo(params.slug);
  if (info === 'unavailable') {
    return { unavailable: true, slug: params.slug };
  }
  if (info === 'not_found') {
    return { notFound: true, slug: params.slug };
  }
  return { tenant: info };
};

export const actions: Actions = {
  default: async ({ request, cookies, params }) => {
    const formData = await request.formData();
    const email = formData.get('email')?.toString() || '';
    const password = formData.get('password')?.toString() || '';

    if (!email || !password) {
      return fail(400, { error: m.account_err_email_password(), email });
    }

    try {
      const { data, error } = await adminServer.POST('/api/v1/auth/login', {
        body: { email, password, tenant_slug: params.slug },
      });

      if (error || !data) {
        const refused = extractErrorCode(error) === 'invalid_credentials';
        return fail(401, { error: refused ? m.error_invalid_credentials() : extractError(error, m.error_invalid_credentials()), email });
      }

      openSession(cookies, 'admin', params.slug, data);
    } catch (e) {
      if (e && typeof e === 'object' && 'status' in e) throw e;
      return fail(500, { error: m.account_err_unreachable(), email });
    }

    redirect(303, `/t/${params.slug}/`);
  },
};
