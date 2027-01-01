import { describe, expect, it } from 'vitest';
import type { components } from './generated/api-types';
import { newRoute, parseTags, routeForm, routePatch, routeProblem, slotHolders } from './route-form';

type Route = components['schemas']['RouteListItem'];

const route = {
  id: 'r1',
  alias: 'fast',
  server_id: 's1',
  model_id: 'm1',
  preset_id: 'p1',
  priority: 2,
  weight: 0,
  tags: ['*', 'opencode'],
  default_for_tags: ['*'],
  client_slots: ['fast'],
  qos_class_ids: [],
} as unknown as Route;

const filled = () => ({ ...routeForm(null), alias: 'a', server_id: 's1', model_id: 'm1' });

describe('routeForm', () => {
  it('offers a new route to every client', () => {
    expect(routeForm(null)).toMatchObject({ tags: '*', default_for_tags: '', priority: 0, weight: 1 });
  });

  it('keeps a weight of 0 and an empty tag list', () => {
    expect(routeForm(route).weight).toBe(0);
    expect(routeForm({ ...route, tags: [] }).tags).toBe('');
  });
});

describe('parseTags', () => {
  it('drops spaces and empty items', () => {
    expect(parseTags(' a, ,b,, ')).toEqual(['a', 'b']);
  });
});

describe('routeProblem', () => {
  it('is empty for a form that can be saved', () => {
    expect(routeProblem(filled())).toBe('');
  });

  it('refuses a form without a name, a model, or a number', () => {
    expect(routeProblem({ ...filled(), alias: ' ' })).not.toBe('');
    expect(routeProblem({ ...filled(), model_id: '' })).not.toBe('');
    expect(routeProblem({ ...filled(), weight: undefined })).not.toBe('');
  });

  it('refuses a default for a client the route is not offered to', () => {
    expect(routeProblem({ ...filled(), tags: 'opencode', default_for_tags: 'codex' })).toContain('codex');
    expect(routeProblem({ ...filled(), tags: 'opencode, codex', default_for_tags: 'codex' })).toBe('');
  });
});

describe('newRoute', () => {
  it('carries the slots and the classes with the route', () => {
    const body = newRoute({ ...filled(), client_slots: ['plan'], qos_class_ids: ['q1'] }, false);
    expect(body).toMatchObject({ client_slots: ['plan'], qos_class_ids: ['q1'], reassign_default_tags: false });
  });
});

describe('routePatch', () => {
  it('clears what was emptied and leaves the slots out when they did not change', () => {
    const body = routePatch(route, { ...routeForm(route), preset_id: '' }, false);
    expect(body).toMatchObject({ preset_id: null, cache_preset_id: null, client_context_window: null });
    expect(body).not.toHaveProperty('client_slots');
  });

  it('sends the slots when they changed', () => {
    expect(routePatch(route, { ...routeForm(route), client_slots: [] }, true)).toMatchObject({ client_slots: [], reassign_default_tags: true });
  });
});

describe('slotHolders', () => {
  const others = [route, { ...route, id: 'r2', alias: 'other', client_slots: ['plan'] } as Route];

  it('names the alias that loses the slot', () => {
    expect(slotHolders(others, ['plan'], { id: 'r1', alias: 'fast' })).toEqual([{ slot: 'plan', alias: 'other' }]);
  });

  it('does not name the route itself, nor another target of the same alias', () => {
    expect(slotHolders(others, ['fast'], { id: 'r1', alias: 'x' })).toEqual([]);
    expect(slotHolders(others, ['fast'], { id: null, alias: 'fast' })).toEqual([]);
  });
});
