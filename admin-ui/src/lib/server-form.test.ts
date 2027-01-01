import { describe, expect, it } from 'vitest';
import {
  applyProvider,
  applyTransport,
  canAskForModels,
  canModelSync,
  isEmptyPatch,
  providerPublishesModelList,
  seedFor,
  serverForm,
  serverPatch,
  transportOwnsUrl,
  transportPassThroughOnly,
  urlRequired,
  type ProviderSeeds,
  type ServerForm,
} from './server-form';

const seeds: ProviderSeeds = {
  openai: { url: 'https://api.openai.com', apiFormat: 'chat_completions', chatEndpointPath: '', transport: 'default' },
  anthropic: { url: 'https://api.anthropic.com', apiFormat: 'anthropic_messages', chatEndpointPath: '', transport: 'default' },
  novita: { url: 'https://api.novita.ai/v3/openai', apiFormat: 'chat_completions', chatEndpointPath: '/chat/completions', transport: 'default' },
  vllm: { url: '', apiFormat: 'chat_completions', chatEndpointPath: '', transport: 'default' },
  azure_openai: { url: '', apiFormat: 'chat_completions', chatEndpointPath: '', transport: 'azure_openai' },
  chatgpt: { url: 'https://chatgpt.com/backend-api/codex', apiFormat: 'responses', chatEndpointPath: '', transport: 'chatgpt_codex' },
};

function form(over: Partial<ServerForm> = {}): ServerForm {
  return {
    name: 'srv',
    provider: 'openai',
    api_key: '',
    expires_on: '',
    upstream_url: 'https://api.openai.com',
    upstream_api_format: 'chat_completions',
    chat_endpoint_path: '',
    transport: 'default',
    ...over,
  };
}

describe('seedFor', () => {
  it('prefers the catalog the running admin-api served', () => {
    expect(seedFor('openai', { openai: { url: 'http://mirror', apiFormat: 'responses', chatEndpointPath: '/c', transport: 'default' } }).url)
      .toBe('http://mirror');
  });

  it('falls back to the seed compiled into this build', () => {
    expect(seedFor('anthropic', {}).apiFormat).toBe('anthropic_messages');
  });
});

describe('applyProvider', () => {
  it('carries the new provider native protocol, not the one left over', () => {
    // A provider chosen for its own wire must arrive speaking it: leaving the
    // protocol behind builds an Anthropic server that talks Chat Completions.
    expect(applyProvider(form(), 'anthropic', seeds).upstream_api_format).toBe('anthropic_messages');
  });

  it('keeps a URL that was typed by hand', () => {
    const next = applyProvider(form({ upstream_url: 'http://my-gateway:9000' }), 'anthropic', seeds);
    expect(next.upstream_url).toBe('http://my-gateway:9000');
  });

  it('replaces a URL still holding the previous provider default', () => {
    // Otherwise the save probes the new provider's credential against the old
    // provider's host.
    expect(applyProvider(form(), 'anthropic', seeds).upstream_url).toBe('https://api.anthropic.com');
  });

  it('fills an empty URL, and empties it for a provider that has no default', () => {
    expect(applyProvider(form({ upstream_url: '' }), 'anthropic', seeds).upstream_url).toBe('https://api.anthropic.com');
    expect(applyProvider(form(), 'vllm', seeds).upstream_url).toBe('');
  });

  it('carries the seed endpoint path and drops one the new provider does not want', () => {
    expect(applyProvider(form(), 'novita', seeds).chat_endpoint_path).toBe('/chat/completions');
    expect(applyProvider(form({ provider: 'novita', chat_endpoint_path: '/chat/completions' }), 'openai', seeds).chat_endpoint_path).toBe('');
  });

  it('follows the provider transport and clears a path that transport forbids', () => {
    const next = applyProvider(form({ provider: 'novita', chat_endpoint_path: '/chat/completions' }), 'azure_openai', seeds);
    expect(next.transport).toBe('azure_openai');
    expect(next.chat_endpoint_path).toBe('');
  });

  it('leaves the address alone for a form that does not own it', () => {
    // A replicable server is addressed by its endpoints. A provider pick that
    // set the URL here would re-point the primary replica and leave its
    // siblings behind — from a field the form does not even show.
    const next = applyProvider(form(), 'anthropic', seeds, true);
    expect(next.upstream_url).toBe('https://api.openai.com');
    expect(next.provider).toBe('anthropic');
    // Everything the form DOES own still follows the provider.
    expect(next.upstream_api_format).toBe('anthropic_messages');
    // And the save carries no address, so no replica is touched.
    expect('upstream_url' in serverPatch(form(), next)).toBe(false);
  });

  it('leaves the name and the credential alone', () => {
    const next = applyProvider(form({ name: 'prod', api_key: 'sk-typed' }), 'anthropic', seeds);
    expect(next.name).toBe('prod');
    expect(next.api_key).toBe('sk-typed');
  });
});

describe('applyTransport', () => {
  it('clears the endpoint path exactly when the transport owns the URL', () => {
    expect(applyTransport(form({ chat_endpoint_path: '/chat' }), 'aws_bedrock').chat_endpoint_path).toBe('');
    expect(applyTransport(form({ chat_endpoint_path: '/chat' }), 'default').chat_endpoint_path).toBe('/chat');
  });

  it('drops an address that is only the provider default when the transport owns the URL', () => {
    // Otherwise `urlRequired` is satisfied by a value that cannot be right:
    // Azure appends `/openai/v1/…` to whatever it is given, so OpenAI's own
    // host passes every check and only the probe objects — which "Save anyway"
    // exists to overrule.
    const next = applyTransport(form(), 'azure_openai', seeds);
    expect(next.upstream_url).toBe('');
    expect(urlRequired(next, seeds, false)).toBe(true);
  });

  it('keeps an address that was typed by hand, and one under a plain transport', () => {
    expect(applyTransport(form({ upstream_url: 'https://my-resource.openai.azure.com' }), 'azure_openai', seeds).upstream_url)
      .toBe('https://my-resource.openai.azure.com');
    expect(applyTransport(form(), 'default', seeds).upstream_url).toBe('https://api.openai.com');
  });

  it('agrees with transportOwnsUrl', () => {
    expect(transportOwnsUrl('default')).toBe(false);
    for (const t of ['azure_openai', 'azure_openai_entra', 'aws_bedrock', 'google_vertex', 'chatgpt_codex']) {
      expect(transportOwnsUrl(t)).toBe(true);
    }
  });

  it('keeps the address a provider states for its own transport, drops it for another', () => {
    // The ChatGPT provider's default IS its sign-in backend's address…
    const chatgpt = applyProvider(form({ upstream_url: '' }), 'chatgpt', seeds);
    expect(chatgpt.transport).toBe('chatgpt_codex');
    expect(chatgpt.upstream_url).toBe('https://chatgpt.com/backend-api/codex');
    // …while OpenAI's default is not an Azure resource.
    expect(applyTransport(form(), 'azure_openai', seeds).upstream_url).toBe('');
    // And moving the ChatGPT address onto another owning transport drops it.
    expect(applyTransport(chatgpt, 'azure_openai', seeds).upstream_url).toBe('');
  });
});

describe('transportPassThroughOnly', () => {
  it('holds for a sign-in transport and no other', () => {
    expect(transportPassThroughOnly('chatgpt_codex')).toBe(true);
    for (const t of ['default', 'azure_openai', 'azure_openai_entra', 'aws_bedrock', 'google_vertex', null, undefined]) {
      expect(transportPassThroughOnly(t)).toBe(false);
    }
  });
});

describe('urlRequired', () => {
  it('is satisfied by a provider default, demanded without one', () => {
    expect(urlRequired(form(), seeds, false)).toBe(false);
    expect(urlRequired(form({ provider: 'vllm' }), seeds, false)).toBe(true);
  });

  it('is demanded of a keyless pass-through whatever the provider', () => {
    expect(urlRequired(form(), seeds, true)).toBe(true);
  });

  it('is demanded by a transport that owns its URL, even for a provider that has one', () => {
    // Otherwise OpenAI's own host is handed to a transport that appends
    // `/openai/v1/…` to it, and only the probe ever says so.
    for (const transport of ['azure_openai', 'azure_openai_entra', 'aws_bedrock', 'google_vertex']) {
      expect(urlRequired(form({ transport }), seeds, false)).toBe(true);
    }
  });
});

describe('canModelSync', () => {
  it('needs BOTH halves — a provider that lists, on a transport that serves one', () => {
    expect(canModelSync({ provider: 'openai', transport: 'default' })).toBe(true);
    // The provider half alone is not enough…
    expect(canModelSync({ provider: 'openai', transport: 'google_vertex' })).toBe(false);
    // …and neither is the transport half.
    expect(canModelSync({ provider: 'perplexity', transport: 'default' })).toBe(false);
    expect(canModelSync({ provider: 'perplexity', transport: 'google_vertex' })).toBe(false);
    // A sign-in backend's catalogue is the client's own, never discovered.
    expect(canModelSync({ provider: 'chatgpt', transport: 'chatgpt_codex' })).toBe(false);
    expect(canModelSync({ provider: 'openai', transport: 'chatgpt_codex' })).toBe(false);
    // An absent transport is the default one.
    expect(canModelSync({ provider: 'openai' })).toBe(true);
  });

  it('is one question, and Anthropic answers yes to it', () => {
    // Anthropic publishes a model list the gateway reads — at create, on an
    // explicit sync, and on the periodic re-check, which are the same read.
    // Answering no here freezes such a server on whatever it imported when it
    // was made, with no failure recorded anywhere to show for it.
    expect(providerPublishesModelList('anthropic')).toBe(true);
    expect(canModelSync({ provider: 'anthropic', transport: 'default' })).toBe(true);
    // The one provider that publishes none — however it was spelled on the
    // way in, because nothing normalises the stored value.
    expect(providerPublishesModelList('perplexity')).toBe(false);
    expect(providerPublishesModelList('Perplexity')).toBe(false);
    expect(providerPublishesModelList(' PERPLEXITY ')).toBe(false);
    expect(canModelSync({ provider: 'Perplexity', transport: 'default' })).toBe(false);
  });
});

describe('serverPatch', () => {
  it('sends nothing when nothing changed', () => {
    expect(isEmptyPatch(serverPatch(form(), form()))).toBe(true);
  });

  it('omits an untouched URL, so saving another field cannot disturb a replica', () => {
    // The API reads `upstream_url` as the primary endpoint's URL; echoing it
    // back on every save is how an unrelated edit resets a replica.
    const patch = serverPatch(form(), form({ name: 'renamed' }));
    expect(patch).toEqual({ name: 'renamed' });
    expect('upstream_url' in patch).toBe(false);
  });

  it('sends a changed URL', () => {
    expect(serverPatch(form(), form({ upstream_url: 'http://other:8000' })).upstream_url).toBe('http://other:8000');
  });

  it('clears a blanked field with an explicit null, not an empty string', () => {
    const patch = serverPatch(form({ chat_endpoint_path: '/chat' }), form({ chat_endpoint_path: '' }));
    expect(patch.chat_endpoint_path).toBeNull();
  });

  it('does not read a stray space in an address or a path as a change', () => {
    // An address "change" rewrites the primary endpoint and resets its
    // discovery, so a pasted trailing space must not count as one.
    expect(isEmptyPatch(serverPatch(form(), form({ upstream_url: 'https://api.openai.com ' })))).toBe(true);
    expect(isEmptyPatch(serverPatch(form({ chat_endpoint_path: '/chat' }), form({ chat_endpoint_path: ' /chat ' })))).toBe(true);
    expect(serverPatch(form(), form({ upstream_url: ' http://other:8000 ' })).upstream_url).toBe('http://other:8000');
  });

  it('treats an empty credential box as keep, a typed one as rotate', () => {
    expect('api_key' in serverPatch(form(), form())).toBe(false);
    expect(serverPatch(form(), form({ api_key: 'sk-new' })).api_key).toBe('sk-new');
  });

  it('trims a name, and does not report a stored one that has a space as edited', () => {
    // A name is unique: " prod" stored beside "prod" is a second server the
    // console renders identically to the first.
    expect(serverPatch(form(), form({ name: 'prod ' })).name).toBe('prod');
    expect(isEmptyPatch(serverPatch(form({ name: 'srv ' }), form({ name: 'srv' })))).toBe(true);
    expect(isEmptyPatch(serverPatch(form({ name: 'srv ' }), form({ name: 'srv ' })))).toBe(true);
  });

  it('sends the end of a credential only when it is edited: a new key alone lets the old date go', () => {
    const dated = form({ expires_on: '2027-03-01' });
    expect('credential_expires_at' in serverPatch(dated, { ...dated, api_key: 'new' })).toBe(false);
    expect(serverPatch(dated, { ...dated, api_key: 'new', expires_on: '2027-09-01' }).credential_expires_at).toBe('2027-09-01T00:00:00Z');
    expect(serverPatch(dated, { ...dated, expires_on: '' }).credential_expires_at).toBeNull();
    expect(isEmptyPatch(serverPatch(dated, dated))).toBe(true);
  });

  it('shows the stored end of a credential as its day, and sends nothing until it is edited', () => {
    const stored = { ...form(), credential_expires_at: '2027-03-01T00:00:00Z' };
    expect(serverForm(stored).expires_on).toBe('2027-03-01');
    expect(isEmptyPatch(serverPatch(serverForm(stored), serverForm(stored)))).toBe(true);
    expect(serverForm({ ...stored, credential_expires_at: null }).expires_on).toBe('');
  });

  it('carries a provider, protocol and transport change', () => {
    const patch = serverPatch(form(), form({ provider: 'anthropic', upstream_api_format: 'anthropic_messages', transport: 'aws_bedrock' }));
    expect(patch).toMatchObject({ provider: 'anthropic', upstream_api_format: 'anthropic_messages', transport: 'aws_bedrock' });
  });
});

describe('canAskForModels', () => {
  const keyless = { has_credential: false, transport: 'default' };
  it('offers a keyed server, and a keyless self-hosted engine', () => {
    expect(canAskForModels({ ...keyless, provider: 'openai', upstream_url: 'https://api.openai.com', has_credential: true })).toBe(true);
    expect(canAskForModels({ ...keyless, provider: 'vllm', upstream_url: 'http://10.0.0.5:8000' })).toBe(true);
    // A local engine registered under a cloud provider's protocol is self-hosted too.
    expect(canAskForModels({ ...keyless, provider: 'openai', upstream_url: 'http://localhost:8000/v1' })).toBe(true);
  });
  it('does not offer a keyless server at its provider\'s own address, however spelled', () => {
    expect(canAskForModels({ ...keyless, provider: 'openai', upstream_url: 'https://api.openai.com' })).toBe(false);
    expect(canAskForModels({ ...keyless, provider: 'openai', upstream_url: 'HTTPS://API.OPENAI.COM/ ' })).toBe(false);
    expect(canAskForModels({ ...keyless, provider: 'openai', upstream_url: '' })).toBe(false);
    expect(canAskForModels({ ...keyless, provider: 'openai', upstream_url: null })).toBe(false);
  });
  it('never offers a server whose models cannot be discovered', () => {
    expect(canAskForModels({ ...keyless, provider: 'perplexity', upstream_url: 'http://x', has_credential: true })).toBe(false);
  });
});
