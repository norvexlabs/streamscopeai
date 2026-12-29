// The hosted classifiers the guardrail backend can call, and what the console
// sends for their credential. The gateway checks both again: this only shapes
// the form.

import type { components } from '#lib/generated/api-types.js';
import { m } from '#lib/paraglide/messages.js';

export type ClassifierProtocol = components['schemas']['ClassifierProtocol'];

export interface VendorInfo {
  label: string;
  urlPlaceholder: string;
  urlHelp: string;
  /** `api_key` (with Lakera's optional project) or a service-account file. */
  credential: 'api_key' | 'service_account';
  /** The API key may name a project of the vendor. */
  project?: true;
}

export const VENDORS: Partial<Record<ClassifierProtocol, VendorInfo>> = {
  lakera_guard: {
    // i18n-ok: product name
    label: 'Lakera Guard',
    urlPlaceholder: 'https://api.lakera.ai/v2/guard',
    get urlHelp() { return m.guardrail_vendor_lakera_url_help(); },
    credential: 'api_key',
    project: true,
  },
  azure_prompt_shields: {
    // i18n-ok: product name
    label: 'Azure AI Content Safety — Prompt Shields',
    urlPlaceholder: 'https://<resource>.cognitiveservices.azure.com',
    get urlHelp() { return m.guardrail_vendor_azure_url_help(); },
    credential: 'api_key',
  },
  google_model_armor: {
    // i18n-ok: product name
    label: 'Google Cloud Model Armor',
    urlPlaceholder:
      'https://modelarmor.<location>.rep.googleapis.com/v1/projects/<project>/locations/<location>/templates/<template>:sanitizeUserPrompt',
    get urlHelp() { return m.guardrail_vendor_google_url_help(); },
    credential: 'service_account',
  },
  aws_bedrock_guardrails: {
    // i18n-ok: product name
    label: 'AWS Bedrock Guardrails',
    urlPlaceholder: 'https://bedrock-runtime.<region>.amazonaws.com/guardrail/<id>/version/<version>/apply',
    get urlHelp() { return m.guardrail_vendor_aws_url_help(); },
    credential: 'api_key',
  },
};

export function isVendor(p: ClassifierProtocol): boolean {
  return VENDORS[p] !== undefined;
}

export interface CredentialForm {
  apiKey: string;
  projectId: string;
  serviceAccount: string;
}

/**
 * The PATCH `credential` value for what the form holds: `undefined` keeps the
 * stored one (nothing typed, or a protocol that takes none), `''` clears it
 * (whatever the protocol), an object sets it.
 */
export function credentialBody(
  p: ClassifierProtocol,
  form: CredentialForm,
  clear: boolean,
): Record<string, string> | '' | undefined {
  // A stored credential can be cleared whatever the protocol now is.
  if (clear) return '';
  if (!isVendor(p)) return undefined;
  const vendor = VENDORS[p];
  if (vendor?.credential === 'service_account') {
    const file = form.serviceAccount.trim();
    return file === '' ? undefined : { service_account_json: file };
  }
  const key = form.apiKey.trim();
  if (key === '') return undefined;
  const project = form.projectId.trim();
  return vendor?.project && project !== '' ? { api_key: key, project_id: project } : { api_key: key };
}

/** The host (and port) a URL names, lowercased; `null` for no URL. */
function endpointHost(url: string): string | null {
  try {
    return new URL(url.trim()).host.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Whether a stored credential still applies to what the form holds: it is
 * bound to the protocol and endpoint host it was saved for, as the gateway
 * binds it.
 */
export function credentialApplies(
  form: { protocol: ClassifierProtocol; url: string },
  saved: { protocol: ClassifierProtocol; url: string },
): boolean {
  const host = endpointHost(form.url);
  return form.protocol === saved.protocol && host !== null && host === endpointHost(saved.url);
}
