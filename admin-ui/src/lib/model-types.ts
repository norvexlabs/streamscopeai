/** The media a model works on, as a person reads it; the stored value stays the wire's. */
import type { TagColor } from './components/TagBadge.svelte';
import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';

export type ModelType = components['schemas']['ModelType'];

const TYPES: Record<ModelType, { label: () => string; color: TagColor }> = {
  text: { label: () => m.llm_type_text(), color: 'neutral' },
  embedding: { label: () => m.llm_type_embedding(), color: 'blue' },
  audio: { label: () => m.llm_type_audio(), color: 'cyan' },
  image: { label: () => m.llm_type_image(), color: 'violet' },
  video: { label: () => m.llm_type_video(), color: 'indigo' },
  rerank: { label: () => m.llm_type_rerank(), color: 'orange' },
};

export const MODEL_TYPES = Object.keys(TYPES) as ModelType[];

export function isModelType(value: string | null | undefined): value is ModelType {
  return value != null && Object.hasOwn(TYPES, value);
}

export function modelTypeLabel(type: string): string {
  return isModelType(type) ? TYPES[type].label() : type;
}

export function modelTypeColor(type: string): TagColor {
  return isModelType(type) ? TYPES[type].color : 'neutral';
}
