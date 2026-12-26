import { redirect } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';

// The requests are on My access; an older `ssai` and bookmarks still name this address.
export const load: PageServerLoad = ({ params }) => {
  redirect(302, `/portal/t/${params.slug}/access`);
};
