// A session's export, on both planes: the levels the API offers, the name the
// downloaded file takes, and the save itself. The file is the API's answer
// byte for byte; nothing here parses, filters or re-indents it.

import type { paths } from '#lib/generated/api-types.js';

type ExportQuery = NonNullable<paths['/api/v1/admin/sessions/{session_id}/export']['get']['parameters']['query']>;

/** How much of a session an export carries. */
export type ExportLevel = NonNullable<ExportQuery['level']>;

/** Every level, most to least content: the order the choice lists them in. */
export const EXPORT_LEVELS: readonly ExportLevel[] = ['full', 'redacted', 'metadata'];

/** The level an export takes unless another is chosen: the API's own default. */
export const DEFAULT_EXPORT_LEVEL: ExportLevel = 'redacted';

/** The file an export is saved as — the name the API's `Content-Disposition`
 *  gives it. */
export function exportFileName(sessionId: string, level: ExportLevel): string {
  return `session-${sessionId}-${level}.json`;
}

/** How long a saved file's object URL outlives the click that saves it. */
const REVOKE_AFTER_MS = 40_000;

/** Saves `blob` — the export as the API sent it — as a file named `fileName`. */
export function saveBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    // A browser may still be reading the blob after the click returns (a
    // large file, a save dialog): the URL is released well after.
    setTimeout(() => URL.revokeObjectURL(url), REVOKE_AFTER_MS);
  }
}
