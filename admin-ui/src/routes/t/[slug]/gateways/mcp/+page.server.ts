import { redirect } from '@sveltejs/kit';

/** Local servers are with the skills: a kept link to their tab leads there. */
export function load({ params, url }) {
  if (url.searchParams.get('tab') === 'local-servers') redirect(302, `/t/${params.slug}/skills?tab=mcp`);
}
