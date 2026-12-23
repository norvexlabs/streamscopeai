import { describe, expect, it } from 'vitest';
import { credentialApplies, credentialBody, isVendor } from './guardrail-vendors.js';

const empty = { apiKey: '', projectId: '', serviceAccount: '' };

describe('isVendor', () => {
  it('is true for the hosted classifiers only', () => {
    expect(isVendor('lakera_guard')).toBe(true);
    expect(isVendor('aws_bedrock_guardrails')).toBe(true);
    expect(isVendor('guardrail_check')).toBe(false);
    expect(isVendor('openai_moderations')).toBe(false);
    expect(isVendor('decision')).toBe(false);
  });
});

describe('credentialBody', () => {
  it('keeps the stored credential when nothing is typed', () => {
    expect(credentialBody('lakera_guard', empty, false)).toBeUndefined();
    expect(credentialBody('google_model_armor', { ...empty, serviceAccount: '  ' }, false)).toBeUndefined();
  });

  it('never sends a credential for a self-hosted classifier', () => {
    expect(credentialBody('guardrail_check', { ...empty, apiKey: 'k' }, false)).toBeUndefined();
    expect(credentialBody('openai_moderations', { ...empty, apiKey: 'k' }, false)).toBeUndefined();
  });

  it('sends a key a decision model asks for, and nothing without one', () => {
    expect(credentialBody('decision', { ...empty, apiKey: ' k ', projectId: 'p' }, false)).toEqual({ api_key: 'k' });
    expect(credentialBody('decision', empty, false)).toBeUndefined();
  });

  it('clears on request, also once back on a self-hosted classifier', () => {
    expect(credentialBody('azure_prompt_shields', { ...empty, apiKey: 'k' }, true)).toBe('');
    expect(credentialBody('guardrail_check', empty, true)).toBe('');
  });

  it('sends the key, and the Lakera project only to Lakera', () => {
    expect(credentialBody('lakera_guard', { ...empty, apiKey: ' sk ', projectId: ' p1 ' }, false)).toEqual({
      api_key: 'sk',
      project_id: 'p1',
    });
    expect(credentialBody('lakera_guard', { ...empty, apiKey: 'sk' }, false)).toEqual({ api_key: 'sk' });
    expect(credentialBody('aws_bedrock_guardrails', { ...empty, apiKey: 'k', projectId: 'p' }, false)).toEqual({
      api_key: 'k',
    });
  });

  it('sends the service-account file for Model Armor, never an API key', () => {
    expect(credentialBody('google_model_armor', { ...empty, apiKey: 'k', serviceAccount: '{"a":1}' }, false)).toEqual({
      service_account_json: '{"a":1}',
    });
    expect(credentialBody('google_model_armor', { ...empty, apiKey: 'k' }, false)).toBeUndefined();
  });
});

describe('credentialApplies', () => {
  const saved = { protocol: 'lakera_guard' as const, url: 'https://api.lakera.ai/v2/guard' };

  it('holds for the same protocol and host, whatever the path or case', () => {
    expect(credentialApplies({ protocol: 'lakera_guard', url: 'https://API.lakera.ai/v2/guard' }, saved)).toBe(true);
  });

  it('fails on another host, port or protocol', () => {
    expect(credentialApplies({ protocol: 'lakera_guard', url: 'https://eu.api.lakera.ai/v2/guard' }, saved)).toBe(false);
    expect(credentialApplies({ protocol: 'lakera_guard', url: 'https://api.lakera.ai:8443/v2/guard' }, saved)).toBe(false);
    expect(credentialApplies({ protocol: 'azure_prompt_shields', url: saved.url }, saved)).toBe(false);
    expect(credentialApplies({ protocol: 'lakera_guard', url: 'not a url' }, saved)).toBe(false);
  });
});
