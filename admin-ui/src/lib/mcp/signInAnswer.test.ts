import { describe, expect, it } from 'vitest';
import { signInAnswer } from './signInAnswer.js';

describe('signInAnswer', () => {
  it('reads the callback fragment, escapes included', () => {
    expect(signInAnswer('#state=ab.c-_&code=x%2By%26z')).toEqual({ state: 'ab.c-_', code: 'x+y&z' });
    expect(signInAnswer('#state=s&code=c&iss=https%3A%2F%2Fidp.example%2F')).toEqual({
      state: 's',
      code: 'c',
      iss: 'https://idp.example/',
    });
  });

  it('ignores every other fragment', () => {
    for (const hash of ['', '#', '#section', '#state=s', '#code=c', '#state=&code=c']) {
      expect(signInAnswer(hash)).toBeNull();
    }
  });
});
