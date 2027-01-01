/**
 * The form of a downstream route (or of an override on a pass-through), and what a
 * save sends of it. A route is a pointer to a model and one of its presets: windows,
 * protocol and capabilities are the model's own.
 */
import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';

type Route = components['schemas']['RouteListItem'];
type CreateRouteRequest = components['schemas']['CreateRouteRequest'];
type UpdateRouteRequest = components['schemas']['UpdateRouteRequest'];
export type ClientSlot = components['schemas']['ClientSlot'];

export interface RouteForm {
  alias: string;
  server_id: string;
  model_id: string;
  /** '' = the model's default preset. */
  preset_id: string;
  /** '' = the alias is not cached. */
  cache_preset_id: string;
  /** Empty = every class. */
  qos_class_ids: string[];
  priority?: number;
  weight?: number;
  client_context_window?: number;
  /** Comma-separated client ids. */
  tags: string;
  default_for_tags: string;
  client_slots: ClientSlot[];
}

export function routeForm(route: Route | null): RouteForm {
  return {
    alias: route?.alias ?? '',
    server_id: route?.server_id ?? '',
    model_id: route?.model_id ?? '',
    preset_id: route?.preset_id ?? '',
    cache_preset_id: route?.cache_preset_id ?? '',
    qos_class_ids: [...(route?.qos_class_ids ?? [])],
    priority: route?.priority ?? 0,
    weight: route?.weight ?? 1,
    client_context_window: route?.client_context_window ?? undefined,
    // A new route is offered to every client until someone narrows it.
    tags: route ? route.tags.join(', ') : '*',
    default_for_tags: (route?.default_for_tags ?? []).join(', '),
    client_slots: [...(route?.client_slots ?? [])],
  };
}

export function parseTags(text: string): string[] {
  return text.split(',').map((tag) => tag.trim()).filter((tag) => tag !== '');
}

/** Why the form cannot be saved as it stands; '' when it can. */
export function routeProblem(form: RouteForm): string {
  if (!form.alias.trim()) return m.llm_route_name_required();
  // An edit without a model would be read as "unchanged", and keep the old one.
  if (!form.model_id) return m.llm_route_pick();
  if (typeof form.priority !== 'number' || typeof form.weight !== 'number') return m.llm_route_numbers_required();
  const tags = parseTags(form.tags);
  const orphan = parseTags(form.default_for_tags).find((tag) => !tags.includes(tag));
  return orphan === undefined ? '' : m.llm_route_tag_orphan({ tag: orphan });
}

/** `reassign` takes the default of a client from the route that holds it. */
export function newRoute(form: RouteForm, reassign: boolean): CreateRouteRequest {
  return {
    alias: form.alias.trim(),
    model_id: form.model_id,
    preset_id: form.preset_id || undefined,
    cache_preset_id: form.cache_preset_id || undefined,
    qos_class_ids: form.qos_class_ids,
    client_slots: form.client_slots,
    priority: form.priority,
    weight: form.weight,
    client_context_window: form.client_context_window || undefined,
    tags: parseTags(form.tags),
    default_for_tags: parseTags(form.default_for_tags),
    reassign_default_tags: reassign,
  };
}

const sameSlots = (a: readonly ClientSlot[], b: readonly ClientSlot[]) => a.length === b.length && a.every((slot) => b.includes(slot));

/** The slots are sent only when they changed here: another administrator may have
 *  given one to another route meanwhile, and this save does not take it back. */
export function routePatch(route: Route, form: RouteForm, reassign: boolean): UpdateRouteRequest {
  return {
    alias: form.alias.trim(),
    model_id: form.model_id,
    preset_id: form.preset_id || null,
    cache_preset_id: form.cache_preset_id || null,
    qos_class_ids: form.qos_class_ids,
    priority: form.priority,
    weight: form.weight,
    client_context_window: form.client_context_window || null,
    tags: parseTags(form.tags),
    default_for_tags: parseTags(form.default_for_tags),
    reassign_default_tags: reassign,
    ...(sameSlots(form.client_slots, route.client_slots) ? {} : { client_slots: form.client_slots }),
  };
}

/** For each slot chosen, the alias that holds it now and loses it. Another target of
 *  the same alias is the same alias to every client: it loses nothing. */
export function slotHolders(
  routes: readonly Pick<Route, 'id' | 'alias' | 'client_slots'>[],
  slots: readonly ClientSlot[],
  self: { id: string | null; alias: string },
): { slot: ClientSlot; alias: string }[] {
  return slots.flatMap((slot) => {
    const holder = routes.find((r) => r.client_slots.includes(slot) && r.id !== self.id && r.alias !== self.alias);
    return holder ? [{ slot, alias: holder.alias }] : [];
  });
}
