import { fail, redirect } from '@sveltejs/kit';
import { extractError, extractErrorCode } from '#lib/api-helpers.js';
import { portalHomePath } from '#lib/home.js';
import type { Actions, PageServerLoad } from './$types';
import { getTenantAuthInfo } from '#lib/server/tenant-auth.js';
import { portalServer } from '#lib/portal-server-client.js';
import { safeReturnTo } from '#lib/server/return-to.js';
import { m } from '#lib/paraglide/messages.js';
import { openSession } from '#lib/server/session-cookies.js';

export const load: PageServerLoad = async ({ params, cookies, url }) => {
  if (cookies.get('portal_session')) {
    const returnTo = safeReturnTo(url.searchParams.get('return_to'));
    redirect(303, returnTo ?? portalHomePath(params.slug));
  }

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
  default: async ({ request, cookies, params, url }) => {
    const formData = await request.formData();
    const email = formData.get('email')?.toString() || '';
    const password = formData.get('password')?.toString() || '';

    if (!email || !password) {
      return fail(400, { error: m.portal_login_email_password_required(), email });
    }

    try {
      const { data, error } = await portalServer.POST('/api/v1/portal/auth/login', {
        body: { email, password, tenant_slug: params.slug },
      });

      if (error || !data) {
        const refused = extractErrorCode(error) === 'invalid_credentials';
        return fail(401, {
          error: refused ? m.portal_login_invalid_credentials() : extractError(error, m.portal_login_invalid_credentials()),
          email,
        });
      }

      openSession(cookies, 'portal', params.slug, data);
    } catch (e) {
      if (e && typeof e === 'object' && 'status' in e) throw e;
      return fail(500, { error: m.portal_login_auth_service_failed(), email });
    }

    const returnTo = safeReturnTo(url.searchParams.get('return_to'));
    redirect(303, returnTo ?? portalHomePath(params.slug));
  },
};
