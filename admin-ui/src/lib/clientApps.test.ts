import { describe, expect, it } from 'vitest';
import type { AppInfo } from '#lib/api-types.js';
import { appForUserAgent, appMatches, patternLines } from './clientApps.js';

const app = (id: string, ua_patterns: string[] = []): AppInfo =>
  ({ id, name: id.toUpperCase(), description: '', url: '', builtin: true, ua_patterns, referer_patterns: [], prompt_patterns: [] });

describe('client apps', () => {
  it('reads one pattern on each line, commas included', () => {
    expect(patternLines(' you are a, b \n\n  c/\n')).toEqual(['you are a, b', 'c/']);
    expect(patternLines(' \n ')).toEqual([]);
  });

  it('takes the first app by id for a User-Agent, never one with an empty pattern', () => {
    const apps = [app('a-empty', ['', ' ']), app('z', ['code']), app('b', ['Claude-Code/'])];
    expect(appForUserAgent(apps, 'claude-code/2.0')?.id).toBe('b');
    expect(appForUserAgent([...apps].reverse(), 'claude-code/2.0')?.id).toBe('b');
    expect(appForUserAgent(apps, 'curl/8')).toBeUndefined();
  });

  it('finds an app by its name or a pattern', () => {
    expect(appMatches(app('cursor', ['Electron/']), ' electron ')).toBe(true);
    expect(appMatches(app('cursor'), 'vibe')).toBe(false);
    expect(appMatches(app('cursor'), '  ')).toBe(true);
  });
});
