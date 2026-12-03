import { describe, expect, it } from 'vitest';
import { DEFAULT_EXPORT_LEVEL, EXPORT_LEVELS, exportFileName } from '#lib/sessionExport.js';

describe('exportFileName', () => {
  it('names the session and the level, as the API does', () => {
    const id = '0b6f2c1e-3d4a-4f5b-8c9d-0e1f2a3b4c5d';
    expect(exportFileName(id, 'redacted')).toBe(`session-${id}-redacted.json`);
    expect(exportFileName(id, 'full')).toBe(`session-${id}-full.json`);
    expect(exportFileName(id, 'metadata')).toBe(`session-${id}-metadata.json`);
  });
});

describe('export levels', () => {
  it('defaults to the redacted level, one of those offered', () => {
    expect(DEFAULT_EXPORT_LEVEL).toBe('redacted');
    expect(EXPORT_LEVELS).toContain(DEFAULT_EXPORT_LEVEL);
    expect(new Set(EXPORT_LEVELS).size).toBe(3);
  });
});
