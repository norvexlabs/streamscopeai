import { m } from '#lib/paraglide/messages.js';
import { adminApi } from '#lib/api-client.js';
import { extractError, extractErrorCode, updateSettings, type TenantSettings } from '#lib/api-helpers.js';
import type { components } from '#lib/generated/api-types.js';
import { useDraft, type Draft } from '#lib/draft.svelte.js';
import { outOfRange } from '#lib/numberRange.js';
import { toast } from '#lib/toast.svelte.js';

type Ranges = components['schemas']['SettingRanges'];
/** The settings of a tab, under their API names. */
type Values<K extends keyof TenantSettings> = Pick<TenantSettings, K>;

/**
 * A Settings tab as one form: read once, edited, saved together. It sends only
 * what changed. Shown inside `<StoredForm>`, with `<SaveBar>` over several cards
 * or `<SaveRow>` in one.
 */
class SettingsForm<K extends keyof TenantSettings> {
	loading = $state(true);
	loadError = $state('');
	saving = $state(false);
	/** What each number may be, as the server checks it. Read with the values. */
	ranges = $state<Ranges | null>(null);

	constructor(
		readonly draft: Draft<Values<K>>,
		private readonly keys: readonly K[],
		/** What the form is called in a message: "Failed to save the agent settings". In French a masculine plural ("paramètres de l’agent"). */
		private readonly name: string,
		private readonly together: readonly (readonly K[])[],
	) {}

	get value(): Values<K> {
		return this.draft.value;
	}

	/** Why a changed number cannot be stored. One that was stored outside the
	 *  limits before stays, and does not block the rest of the form. */
	range(key: K & keyof Ranges): string | null {
		const range = this.ranges?.[key];
		return range && this.draft.changed(key) ? outOfRange(this.value[key], range) : null;
	}

	private read(data: TenantSettings): Values<K> {
		return Object.fromEntries(this.keys.map((k) => [k, data[k]])) as Values<K>;
	}

	load = async (): Promise<void> => {
		this.loading = true;
		const { data, error } = await adminApi.GET('/api/v1/admin/settings');
		this.loadError = error ? extractError(error) : '';
		if (data) {
			this.ranges = data.ranges;
			this.draft.seed(this.read(data));
		}
		this.loading = false;
	};

	save = async (): Promise<void> => {
		this.saving = true;
		const sent = this.draft.snapshot();
		const { data, error } = await updateSettings(this.draft.changes(this.together));
		if (error) {
			toast.error(m.settings_form_save_failed({ name: this.name }), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
		} else {
			// The answer holds what others stored meanwhile, which this save did not send.
			this.draft.savedChanges(sent, data ? this.read(data) : sent, this.together);
			toast.success(m.settings_form_saved({ name: `${this.name.charAt(0).toUpperCase()}${this.name.slice(1)}` }));
		}
		this.saving = false;
	};
}

export function useSettingsForm<K extends keyof TenantSettings>(
	name: string,
	keys: readonly K[],
	together: readonly (readonly NoInfer<K>[])[] = [],
): SettingsForm<K> {
	// Empty until the stored values are read: `<StoredForm>` shows no field before.
	return new SettingsForm<K>(useDraft<Values<K>>({} as Values<K>), keys, name, together);
}
