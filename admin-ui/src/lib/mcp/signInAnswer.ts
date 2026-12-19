/** What an MCP provider answered to a sign-in, as the callback passes it to the
 *  Sign-ins page. */
export interface SignInAnswer {
  state: string;
  code: string;
  iss?: string;
}

/** The answer in a URL fragment (`#state=…&code=…&iss=…`), or `null` for any
 *  other fragment. */
export function signInAnswer(hash: string): SignInAnswer | null {
  const params = new URLSearchParams(hash.replace(/^#/, ''));
  const state = params.get('state');
  const code = params.get('code');
  if (!state || !code) return null;
  const iss = params.get('iss');
  return iss ? { state, code, iss } : { state, code };
}
