// A link to one request of the list (`?request_id=`), as alerts and tickets keep
// it, opens that request's page.
import { redirect } from '@sveltejs/kit';
import { requestHref } from '#lib/deeplinks.js';
import { scopeHref } from '#lib/tenant.js';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ url, params }) => {
	const id = url.searchParams.get('request_id');
	if (id) redirect(307, scopeHref(params.slug, url.pathname, requestHref(id, url.searchParams.get('workspace_id'))));
};
