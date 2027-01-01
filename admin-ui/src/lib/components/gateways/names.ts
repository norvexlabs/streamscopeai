/** How the gateway's pages name what they count and what a server speaks. */
import { UPSTREAM_FORMATS } from '#lib/constants.js';
import { m } from '#lib/paraglide/messages.js';

/** The protocol of a server or of one of its models; a stored one that is not known, as it is. */
export function upstreamFormatLabel(format: string | null | undefined): string {
  return UPSTREAM_FORMATS.find((f) => f.value === (format || 'chat_completions'))?.label ?? format ?? '--';
}

export const modelsText = (count: number) => (count === 1 ? m.llm_count_models_one() : m.llm_count_models_other({ count }));
export const routesText = (count: number) => (count === 1 ? m.llm_count_routes_one() : m.llm_count_routes_other({ count }));
export const endpointsText = (count: number) => (count === 1 ? m.llm_count_endpoints_one() : m.llm_count_endpoints_other({ count }));
