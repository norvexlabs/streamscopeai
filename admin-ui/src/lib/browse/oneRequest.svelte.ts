import type { AuditKind, AuditLogRow } from '#lib/api-types.js';
import { extractError } from '#lib/api-helpers.js';
import type { BrowsePlane } from './planes.js';
import { m } from '#lib/paraglide/messages.js';

/** One request of the audit log, read by its id: its row, or why there is none.
 *  Only the latest one asked for is kept. */
export function useOneRequest(plane: BrowsePlane) {
	let row = $state.raw<AuditLogRow | null>(null);
	let problem = $state('');
	let gone = $state(false);
	let gen = 0;
	return {
		get row() {
			return row;
		},
		get problem() {
			return problem;
		},
		/** It was read, and there is none: purged, or another's. */
		get gone() {
			return gone;
		},
		/** Shows why it is not read. */
		refuse(why: string) {
			gen++;
			row = null;
			gone = false;
			problem = why;
		},
		async read(id: string, kind: AuditKind, workspaceId: string | undefined) {
			const mine = ++gen;
			row = null;
			gone = false;
			problem = '';
			try {
				const { data, error } = await plane.listAudit({ kind, request_id: id, limit: 1 }, workspaceId ? { workspace_id: workspaceId } : {});
				if (mine !== gen) return;
				row = data?.items[0] ?? null;
				gone = !!data && !row;
				if (!data) problem = extractError(error, m.activity_detail_err());
			} catch (e: unknown) {
				if (mine === gen) problem = extractError(e, m.activity_detail_err());
			}
		},
	};
}
