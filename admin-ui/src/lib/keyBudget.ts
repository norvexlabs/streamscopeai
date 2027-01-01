import { formatAmount, formatCost, formatPercent } from '#lib/formatters.js';
import type { components } from '#lib/generated/api-types.js';
import { m } from '#lib/paraglide/messages.js';

export type BudgetMode = components['schemas']['BudgetMode'];

/** Per-key budget payload shared by the create form, mint form, and edit modal. */
export interface KeyBudget {
  daily_budget?: number | null;
  monthly_budget?: number | null;
  budget_mode: BudgetMode;
}

/**
 * Human-readable per-key budget summary, e.g. "$5/day · $100/mo". Null when the
 * key is uncapped. Shared by every read-only budget chip (admin key card,
 * manager team view, self-service portal list).
 */
export function budgetSummary(
  daily: number | null | undefined,
  monthly: number | null | undefined,
): string | null {
  const parts: string[] = [];
  if (daily != null) parts.push(m.budget_per_day({ amount: formatCost(daily) }));
  if (monthly != null) parts.push(m.budget_per_month({ amount: formatCost(monthly) }));
  return parts.length > 0 ? parts.join(' · ') : null;
}

/**
 * Spend-vs-cap line for a single window, e.g. "$2.10 / $5.00 (42%)". Returns
 * null when the window is uncapped (`cap` blank/0). Shared by every surface that
 * shows live spend next to a budget cap (per-key, per-user override, workspace
 * ceiling). `spent` defaults to 0 — an absent counter means no spend yet.
 */
export function spendVsCap(
  cap: number | null | undefined,
  spent: number | null | undefined,
): string | null {
  if (cap == null || cap <= 0) return null;
  const s = spent ?? 0;
  // Exact amounts (not abbreviated) — a spend/cap comparison must stay precise.
  return `${formatAmount(s)} / ${formatAmount(cap)} (${formatPercent(Math.round((s / cap) * 100), 0)})`;
}

/** Whether a typed cap can be saved: any amount above 0. */
export function isValidCap(v: number): boolean {
  return Number.isFinite(v) && v > 0;
}

/**
 * The per-key budget of a form's fields (`null` = the field is empty). Both
 * empty is no budget; a cap that is not above 0 is refused, never read as "no
 * budget": the key would then spend without a limit.
 */
export function readKeyBudget(
  daily: number | null,
  monthly: number | null,
  mode: BudgetMode,
): { ok: true; budget: KeyBudget | undefined } | { ok: false } {
  if ([daily, monthly].some((v) => v !== null && !isValidCap(v))) return { ok: false };
  if (daily === null && monthly === null) return { ok: true, budget: undefined };
  return { ok: true, budget: { daily_budget: daily, monthly_budget: monthly, budget_mode: mode } };
}
