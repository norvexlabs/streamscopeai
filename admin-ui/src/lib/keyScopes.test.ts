import { describe, expect, it } from 'vitest';
import { keyOriginLabel } from './keyScopes.js';

describe('keyOriginLabel', () => {
  it('names the device, else who made the key, else that it is not known', () => {
    expect(keyOriginLabel('owner', 'laptop-1')).toBe('Made by ssai on laptop-1');
    expect(keyOriginLabel('owner', null)).toBe('Made by its user');
    expect(keyOriginLabel('manager', null)).toBe('Made by a manager');
    expect(keyOriginLabel('admin', null)).toBe('Made by an administrator');
    expect(keyOriginLabel('member', null)).toBe('Asked for and taken by a member');
    expect(keyOriginLabel('member', null, 'dana@example.com')).toBe('Asked for and taken by dana@example.com');
    expect(keyOriginLabel(null, null)).toBe('Maker not recorded');
    expect(keyOriginLabel('manager', null, 'dana@example.com')).toBe('Made by dana@example.com (manager)');
    expect(keyOriginLabel('admin', null, 'dana@example.com')).toBe('Made by dana@example.com (administrator)');
  });
});
