import { adminApi } from '#lib/api-client.js';
import { extractError } from '#lib/api-helpers.js';

/**
 * What an administrator copies into the OAuth app at a provider: the redirect
 * URI and the home page. Both come from the settings, because the API can have
 * another address than the console: never build them from `window.location`.
 */
export class OauthUrls {
	/** `null` before the read, and while no public URL is set. */
	redirectUri = $state<string | null>(null);
	homepage = $state<string | null>(null);
	/** Why the settings could not be read: then nothing says whether a URL is set. */
	failure = $state('');

	/** Reads them, unless a read already gave the redirect URI. */
	async load(): Promise<void> {
		if (this.redirectUri !== null) return;
		this.failure = '';
		const { data, error } = await adminApi.GET('/api/v1/admin/settings');
		if (error) {
			this.failure = extractError(error);
			return;
		}
		this.redirectUri = data?.mcp_oauth_redirect_uri ?? null;
		this.homepage = data?.admin_public_url ?? data?.api_public_url ?? null;
	}
}
