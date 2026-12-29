/**
 * CLI device-grant approval page (RFC 8628).
 *
 * `ssai login --device` shows the user a short XXXX-XXXX code plus
 * this page's URL. The user — often on a different machine from the CLI —
 * logs into the portal (the consent whitelist in hooks.server.ts lets this
 * page run its own login redirect), types the code, and approves or denies.
 * The CLI's token-endpoint poll picks the decision up within its polling
 * interval.
 *
 * The code is only ever typed: a code in the URL is ignored, so no link leads
 * straight to "Approve".
 */

import { fail } from '@sveltejs/kit';
import { m } from '#lib/paraglide/messages.js';
import type { Actions, PageServerLoad } from './$types';
import type { components } from '#lib/generated/api-types.js';
import { isValidSlug, postAuthorize, redirectToLogin } from '#lib/server/oauth-consent.js';

type DevicePreview = components['schemas']['DeviceConsentPreviewResponse'];

export const load: PageServerLoad = async ({ params, locals }) => {
  const slug = params.slug;
  if (!isValidSlug(slug)) {
    return { error: m.consent_err_slug(), slug: '' };
  }

  const portalToken = locals.portal_token;
  if (!portalToken) {
    const returnTo = `/portal/t/${slug}/cli/device`;
    const error = await redirectToLogin(slug, returnTo);
    return { error, slug };
  }

  return { slug };
};

/** Every refusal has one shape, so the page reads it without asking which step
 *  failed. */
function refused(status: number, error: string, errorCode?: string, userCode = '') {
  return fail(status, { error, errorCode, userCode });
}

async function postDecision(
  slug: string,
  portalToken: string | undefined,
  request: Request,
  action: 'device/approve' | 'device/deny',
) {
  if (!portalToken) {
    return refused(401, m.common_session_expired());
  }
  const userCode = (await request.formData()).get('user_code')?.toString() ?? '';
  if (!userCode) {
    return refused(400, m.consent_err_device_code());
  }
  const result = await postAuthorize('cli', slug, action, portalToken, { user_code: userCode });
  if (result.outcome === 'error') {
    return refused(result.status, result.message, result.code, userCode);
  }
  return { decided: action === 'device/approve' ? 'approved' : 'denied' };
}

export const actions: Actions = {
  preview: async ({ params, request, locals }) => {
    if (!locals.portal_token) {
      return refused(401, m.common_session_expired());
    }
    const userCode = (await request.formData()).get('user_code')?.toString().trim() ?? '';
    const preview = await postAuthorize<DevicePreview>('cli', params.slug, 'device/preview', locals.portal_token, {
      user_code: userCode,
    });
    if (preview.outcome === 'error') {
      return refused(preview.status, preview.message, preview.code, userCode);
    }
    return { preview: preview.data };
  },
  approve: ({ params, request, locals }) =>
    postDecision(params.slug, locals.portal_token, request, 'device/approve'),
  deny: ({ params, request, locals }) =>
    postDecision(params.slug, locals.portal_token, request, 'device/deny'),
};
