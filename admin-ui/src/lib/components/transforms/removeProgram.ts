import { adminApi } from '#lib/api-client.js';
import { extractError } from '#lib/api-helpers.js';
import { ask } from '#lib/ask.svelte.js';
import { m } from '#lib/paraglide/messages.js';
import { toast } from '#lib/toast.svelte.js';

/** Asks, then deletes a program that no profile runs. Answers whether it is gone. */
export async function removeProgram(program: { id: string; name: string; seeded: boolean }): Promise<boolean> {
	const { id, name, seeded } = program;
	const message = seeded ? `${m.transform_delete_ask({ name })} ${m.switch_delete_supplied()}` : m.transform_delete_ask({ name });
	if (!(await ask({ title: m.transform_delete_title(), message, confirmLabel: m.common_delete(), destructive: true }))) return false;
	const { error } = await adminApi.DELETE('/api/v1/admin/transforms/programs/{id}', { params: { path: { id } } });
	if (error) {
		toast.error(m.transform_delete_failed(), { body: extractError(error) });
		return false;
	}
	toast.success(m.transform_deleted());
	return true;
}
