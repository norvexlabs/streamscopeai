/**
 * What the guardrail profile page shows and sends: one row per check, the
 * values the Default's locks leave open, and the smallest PATCH for the edits.
 * A lock is applied by the server alone; here it only narrows what is offered.
 */
import type { components } from '#lib/generated/api-types.js';

type Schemas = components['schemas'];
export type Policy = Schemas['GuardrailPolicyResponse'];
export type CheckView = Schemas['GuardrailCheckView'];
/** The kinds the gateway has of its own. A check's `kind` is one of them, or
 *  names a question of the organisation ({@link questionOf}). */
export type Kind = 'injection' | 'pii';
export type Mode = Schemas['CheckMode'];
export type OnError = Schemas['GuardrailFailMode'];
export type Check = Schemas['Check'];
export type Patch = Schemas['UpdateGuardrailPolicyRequest'];
type CheckPatch = Schemas['GuardrailCheckPatch'];
type Step = Schemas['GuardrailCheckStep'];

/** How a profile takes the values it does not own: a Layered one from the
 *  Default, the two others from the built-in ones. */
export type Place = 'default' | 'standalone' | 'layered';

/** The value of a control that gives up the profile's own value. */
export const FOLLOW = 'follow';
export type Follow = typeof FOLLOW;

/** A policy as the server holds it, and where its profile stands. */
export type Saved = {
	policy: Policy;
	place: Place;
};

/** One check while it is edited: `null` is "no value of its own". */
export type Cell = { mode: Mode | null; on_error: OnError | null; locked: boolean; steps: Step[] | null };
export type PiiDraft = { entities: string[] | null; threshold: number | null; redaction_placeholder: string | null };
export type Draft = { checks: Record<string, Cell>; threshold: number | null; pii: PiiDraft };

type Option<T extends string> = { value: T; label: string };

// ── Words ────────────────────────────────────────────────────────────────

/** What a check is called, and what Enforce does for each kind it exists for. */
export const CHECK_INFO: Record<Schemas['Checkpoint'], { label: string; help: string; enforce: Partial<Record<Kind, string>> }> = {
	user_messages: {
		label: 'User messages',
		help: 'What a user writes, to a model or to an agent.',
		enforce: {
			injection: 'A flagged latest message is refused. An older one is replaced by a notice.',
			pii: 'Each value is masked.',
		},
	},
	client_tool_results: {
		label: 'Tool results from the client',
		help: "Results of tools that ran on the user's computer, and files attached to a message.",
		enforce: { injection: 'The text is replaced by a notice.' },
	},
	mcp_results: {
		label: 'MCP results',
		help: 'What MCP servers answer: tool results, prompts, resources.',
		enforce: { injection: 'A tool result becomes a tool error. Other text is replaced by a notice.' },
	},
	tool_descriptions: {
		label: 'Tool descriptions',
		help: 'What a tool, a prompt or an MCP server says about itself. The model reads it as an instruction.',
		enforce: { injection: 'The description is replaced by a notice. The tool can still be called.' },
	},
	web_pages: {
		label: 'Web pages',
		help: 'Pages and search results that the gateway reads.',
		enforce: { injection: 'The page is replaced by a notice.' },
	},
	agent_content: {
		label: 'Agent replies',
		help: 'What other agents answer. The card of a new agent is checked with the Default profile.',
		enforce: {
			injection: 'The reply is replaced by a notice.',
			pii: 'Each value is masked. A streamed reply is only recorded.',
		},
	},
	model_responses: {
		label: 'Model responses',
		help: 'What the model answers.',
		enforce: { pii: 'Each value is masked. A streamed answer is only recorded.' },
	},
	tool_arguments: {
		label: 'Tool-call arguments',
		help: 'What a model sends to an MCP server. Only payment, bank and identity numbers are looked for.',
		enforce: { pii: 'The call is refused. Nothing is masked.' },
	},
};

/** The name of a check, or its raw one when this console does not know it. */
export function checkLabel(check: string): string {
	return Object.hasOwn(CHECK_INFO, check) ? CHECK_INFO[check as Schemas['Checkpoint']].label : check;
}

const QUESTION = 'question:';

/** The kind of the checks that ask a question. */
export function kindOfQuestion(id: string): string {
	return `${QUESTION}${id}`;
}

/** The id of the question a kind names; `null` for a kind of the gateway's own. */
export function questionOf(kind: string): string | null {
	return kind.startsWith(QUESTION) ? kind.slice(QUESTION.length) : null;
}

/** The words of a check; one this console does not know shows its raw name. */
export function checkWords(view: Pick<CheckView, 'check' | 'kind'>): { label: string; help: string; enforce: string } {
	const known = Object.hasOwn(CHECK_INFO, view.check) ? CHECK_INFO[view.check] : null;
	const asked = questionOf(view.kind) !== null;
	// A text that a question finds is held back as one with an injection is.
	const kind: Kind | null = asked || view.kind === 'injection' ? 'injection' : view.kind === 'pii' ? 'pii' : null;
	const help = asked && view.check === 'agent_content' ? 'What other agents answer. The question is not asked about the card of a new agent.' : (known?.help ?? '');
	return { label: checkLabel(view.check), help, enforce: (kind && known?.enforce[kind]) ?? '' };
}

const MODE_NAME: Record<Mode, string> = { off: 'Off', observe: 'Observe', enforce: 'Enforce' };
const MODE_LABEL: Record<Mode, string> = {
	off: 'Off, not checked',
	observe: 'Observe, record only',
	enforce: 'Enforce, act on it',
};
const ON_ERROR_LABEL: Record<OnError, string> = { open: 'Send it anyway', closed: 'Withhold it' };

// In order of strictness: a lock leaves open its own value and those after it.
const MODES: readonly Mode[] = ['off', 'observe', 'enforce'];
const ON_ERRORS: readonly OnError[] = ['open', 'closed'];

export function followLabel(now: string): string {
	return `Default (${now})`;
}

// ── Sensitivity ──────────────────────────────────────────────────────────

export type Band = 'low' | 'medium' | 'high';
export const BANDS: readonly Band[] = ['low', 'medium', 'high'];
export const BAND_NAME: Record<Band, string> = { low: 'Low', medium: 'Medium', high: 'High' };

/** A more sensitive check has a lower threshold. `number` is what a band is
 *  saved as; `from` is where Low and Medium begin. Personal data scores lower
 *  than an injection does, hence two tables. */
const SENSITIVITY: Record<Kind, { number: Record<Band, number>; from: { low: number; medium: number } }> = {
	injection: { number: { low: 0.95, medium: 0.9, high: 0.5 }, from: { low: 0.95, medium: 0.7 } },
	pii: { number: { low: 0.7, medium: 0.5, high: 0.4 }, from: { low: 0.7, medium: 0.45 } },
};

export function bandOf(kind: Kind, threshold: number): Band {
	const { from } = SENSITIVITY[kind];
	if (threshold >= from.low) return 'low';
	return threshold >= from.medium ? 'medium' : 'high';
}

/** The threshold a picked band is saved as: the stored one while it is already
 *  in that band, so picking a band back does not round what the API set. */
export function thresholdOf(kind: Kind, band: Band, stored: number | null): number {
	return stored !== null && bandOf(kind, stored) === band ? stored : SENSITIVITY[kind].number[band];
}

/** What a lock makes of the saved sensitivity, or `null` where it changes
 *  nothing a person sees. Only the server knows it, so an edited value has none. */
export function heldBand(
	kind: Kind,
	view: { own: number | null; inherited: number; effective: number },
	draft: number | null,
): Band | null {
	if (draft !== view.own) return null;
	const held = bandOf(kind, view.effective);
	return held === bandOf(kind, view.own ?? view.inherited) ? null : held;
}

/** The types the lock adds to the saved ones, less those the draft has. */
export function heldEntities(pii: Policy['pii'], draft: PiiDraft): string[] {
	const own = pii.entities ?? pii.inherited.entities;
	const chosen = draft.entities ?? pii.inherited.entities;
	return pii.effective.entities.filter((e) => !own.includes(e) && !chosen.includes(e));
}

// ── Reading ──────────────────────────────────────────────────────────────

export function checkKey(view: Pick<CheckView, 'check' | 'kind'>): string {
	return `${view.kind}:${view.check}`;
}

function cellOf(view: CheckView): Cell {
	return { mode: view.mode, on_error: view.on_error, locked: view.locked, steps: view.steps };
}

export function draftOf(policy: Policy): Draft {
	const { entities, threshold, redaction_placeholder } = policy.pii;
	return {
		checks: Object.fromEntries(policy.checks.map((c) => [checkKey(c), cellOf(c)])),
		threshold: policy.injection.threshold,
		pii: { entities: entities && [...entities], threshold, redaction_placeholder },
	};
}

function atLeast<T>(order: readonly T[], value: T, floor: T | undefined): T {
	return floor !== undefined && order.indexOf(floor) > order.indexOf(value) ? floor : value;
}

/** What a check would run with, saved as `cell`. */
function runs(view: CheckView, cell: Cell): Check {
	const { floor } = view;
	return {
		mode: atLeast(MODES, cell.mode ?? view.inherited.mode, floor?.mode),
		on_error: atLeast(ON_ERRORS, cell.on_error ?? view.inherited.on_error, floor?.on_error),
	};
}

/** A check that is Off has nothing to lock. */
export function canLock(view: CheckView, cell: Cell): boolean {
	return (cell.mode ?? view.inherited.mode) !== 'off';
}

export type CellView = {
	mode: Mode | Follow;
	modes: Option<Mode | Follow>[];
	onError: OnError | Follow;
	/** Empty for a kind whose detector cannot fail. */
	onErrors: Option<OnError | Follow>[];
	/** What the gateway would run, the lock included. */
	runs: Check;
	/** The Default holds this row. */
	held: boolean;
	/** What the lock makes of a weaker value of the profile's own. */
	note: string | null;
};

export function cellView(saved: Saved, view: CheckView, cell: Cell): CellView {
	const layered = saved.place === 'layered';
	const { floor } = view;
	const now = runs(view, cell);
	// On the Default, a locked check cannot be Off until it is unlocked.
	const lowestMode = floor?.mode ?? (saved.place === 'default' && cell.locked ? 'observe' : 'off');
	const modes: Option<Mode | Follow>[] = MODES.slice(MODES.indexOf(lowestMode)).map((value) => ({ value, label: MODE_LABEL[value] }));
	const onErrors: Option<OnError | Follow>[] =
		view.kind === 'pii'
			? []
			: ON_ERRORS.slice(ON_ERRORS.indexOf(floor?.on_error ?? 'open')).map((value) => ({ value, label: ON_ERROR_LABEL[value] }));
	if (layered) {
		modes.unshift({ value: FOLLOW, label: followLabel(MODE_NAME[view.inherited.mode]) });
		if (onErrors.length > 0) onErrors.unshift({ value: FOLLOW, label: followLabel(ON_ERROR_LABEL[view.inherited.on_error]) });
	}
	const weaker: string[] = [];
	if (floor && cell.mode !== null && cell.mode !== now.mode) {
		weaker.push(`This profile says ${MODE_NAME[cell.mode]}. The lock makes it ${MODE_NAME[now.mode]}.`);
	}
	if (floor && onErrors.length > 0 && cell.on_error !== null && cell.on_error !== now.on_error) {
		weaker.push(`When the check fails, this profile says ${ON_ERROR_LABEL[cell.on_error]}. The lock makes it ${ON_ERROR_LABEL[now.on_error]}.`);
	}
	return {
		mode: layered && cell.mode === null ? FOLLOW : now.mode,
		modes,
		onError: layered && cell.on_error === null ? FOLLOW : now.on_error,
		onErrors,
		runs: now,
		held: floor !== null,
		note: weaker.length > 0 ? weaker.join(' ') : null,
	};
}

// ── Who reads ────────────────────────────────────────────────────────────

/** A detector, as a check names it. */
export type DetectorName = Pick<Schemas['DetectorResponse'], 'id' | 'name' | 'protocol' | 'is_guardrail_default'>;

/** The probability a decision model starts with, for the administrator to set. */
const FLAG_FROM = 0.5;

/** A decision model answers with a probability: whoever asks it says from
 *  which one on the answer is a finding. */
function isDecisionModel(id: string | null, all: readonly DetectorName[]): boolean {
	return all.some((d) => d.id === id && d.protocol === 'decision');
}

/** The value of what a newer version stored: shown, never offered. */
const NEWER = 'newer';

/** The one detector `steps` ask, or `null` when they say more than that. */
function onlyDetector(steps: readonly Step[], all: readonly DetectorName[]): string | null {
	const [only] = steps;
	const plain =
		steps.length === 1 && (only.step ?? 1) === 1 && only.clean_below == null && (only.flag_from == null || isDecisionModel(only.detector_id, all));
	return plain ? only.detector_id : null;
}

function detectorName(steps: readonly Step[], all: readonly DetectorName[]): string {
	if (steps.length === 0) {
		const byDefault = all.find((d) => d.is_guardrail_default);
		if (byDefault) return `Default (${byDefault.name})`;
		return all.length > 0 ? 'No detector' : 'The default detector';
	}
	const id = onlyDetector(steps, all);
	if (id === null) return 'Set by a newer version';
	return all.find((d) => d.id === id)?.name ?? 'A deleted detector';
}

export type DetectorChoice = {
	value: string;
	options: Option<string>[];
	/** The detector the Default's lock imposes: nothing is offered. */
	held: string | null;
	/** The profile's own pick that the lock overrides. It still keeps its
	 *  detector from being deleted, so it can be removed. */
	overridden: string | null;
	/** From which probability on the picked decision model finds something;
	 *  `null` while its field is empty, `undefined` for any other detector. */
	flagFrom: number | null | undefined;
};

/** What a row offers for its detector; `null` where there is nothing to say:
 *  the check has its own detector, or it is Off, or the tenant has the default
 *  detector alone, or none, and nothing else is stored. A pick of the profile's own is always shown, Off
 *  or not: while it is stored, its detector cannot be deleted. A question is for
 *  a decision model, and has no default one: its row says who is asked whenever
 *  it is on. */
export function detectorChoice(saved: Saved, view: CheckView, cell: Cell, all: readonly DetectorName[]): DetectorChoice | null {
	const stored = [cell.steps ?? [], view.inherited_steps, view.effective_steps].some((s) => s.length > 0);
	const picked = (view.steps ?? []).length > 0 || (cell.steps ?? []).length > 0;
	const asked = questionOf(view.kind) !== null;
	const idle = runs(view, cell).mode === 'off' || (!asked && all.every((d) => d.is_guardrail_default) && !stored);
	if (view.kind === 'pii' || (idle && !picked)) return null;
	const nobody = asked ? 'nobody' : (all.find((d) => d.is_guardrail_default)?.name ?? (all.length > 0 ? 'no detector' : 'the default detector'));
	const inherited = view.inherited_steps.length > 0 ? detectorName(view.inherited_steps, all) : nobody;
	const none = asked ? 'Choose a decision model' : detectorName([], all);
	const options: Option<string>[] = [
		{ value: FOLLOW, label: saved.place === 'layered' ? followLabel(inherited) : none },
		...all.filter((d) => !asked || d.protocol === 'decision').map((d) => ({ value: d.id, label: d.name })),
	];
	const mine = cell.steps ?? [];
	const value = mine.length === 0 ? FOLLOW : (onlyDetector(mine, all) ?? NEWER);
	if (!options.some((o) => o.value === value)) options.push({ value, label: detectorName(mine, all) });
	const heldBy = asked && view.effective_steps.length === 0 ? 'Nobody' : detectorName(view.effective_steps, all);
	return {
		value,
		options,
		held: view.floor ? heldBy : null,
		overridden: view.floor && mine.length > 0 ? detectorName(mine, all) : null,
		flagFrom: isDecisionModel(onlyDetector(mine, all), all) ? (mine[0].flag_from ?? null) : undefined,
	};
}

/** The injection checks that are on and read nothing: they name no detector,
 *  and the organisation has detectors but no default one. */
export function unreadChecks(saved: Saved, draft: Draft, all: readonly DetectorName[]): string[] {
	if (all.length === 0 || all.some((d) => d.is_guardrail_default)) return [];
	const asksNobody = (view: CheckView) => {
		const cell = draft.checks[checkKey(view)];
		if (view.kind !== 'injection' || runs(view, cell).mode === 'off') return false;
		const mine = cell.steps ?? [];
		return (view.floor ? view.effective_steps : mine.length > 0 ? mine : view.inherited_steps).length === 0;
	};
	return saved.policy.checks.filter(asksNobody).map((view) => checkLabel(view.check));
}

/** The steps a picked option is saved as; what a newer version stored is kept,
 *  and so is the probability set for another decision model. */
export function stepsOf(value: string, cell: Cell, all: readonly DetectorName[]): Step[] | null {
	if (value === FOLLOW) return null;
	if (value === NEWER) return cell.steps;
	if (!isDecisionModel(value, all)) return [{ step: 1, detector_id: value }];
	return [{ step: 1, detector_id: value, flag_from: cell.steps?.[0]?.flag_from ?? FLAG_FROM }];
}

/** The steps with another probability for their decision model. */
export function flaggedFrom(cell: Cell, flagFrom: number | null): Step[] | null {
	return cell.steps && cell.steps.map((s) => ({ ...s, flag_from: flagFrom }));
}

function sameSteps(a: readonly Step[] | null, b: readonly Step[] | null): boolean {
	const text = (steps: readonly Step[] | null) =>
		JSON.stringify((steps ?? []).map((s) => [s.step ?? 1, s.detector_id, s.clean_below ?? null, s.flag_from ?? null]));
	return text(a) === text(b);
}

// ── Saving ───────────────────────────────────────────────────────────────

/** Whether two own values are the same choice. Only a Layered profile tells
 *  "no value" from a value equal to what it would inherit. */
function same<T>(place: Place, a: T | null, b: T | null, inherited: T): boolean {
	return place === 'layered' ? a === b : (a ?? inherited) === (b ?? inherited);
}

/** The chosen types as one comparable text: their order means nothing. */
function typesText(entities: string[] | null): string | null {
	return entities && JSON.stringify([...entities].sort());
}

function sameTypes(saved: Saved, draft: PiiDraft): boolean {
	const { entities, inherited } = saved.policy.pii;
	return same(saved.place, typesText(draft.entities), typesText(entities), JSON.stringify([...inherited.entities].sort()));
}

function checkPatch(saved: Saved, view: CheckView, cell: Cell): CheckPatch | null {
	const patch: CheckPatch = { check: view.check, kind: view.kind };
	if (!same(saved.place, cell.mode, view.mode, view.inherited.mode)) patch.mode = cell.mode;
	if (!same(saved.place, cell.on_error, view.on_error, view.inherited.on_error)) patch.on_error = cell.on_error;
	if (saved.place === 'default' && cell.locked !== view.locked) patch.locked = cell.locked;
	if (!sameSteps(cell.steps, view.steps)) patch.steps = cell.steps;
	if (Object.keys(patch).length === 2) return null;
	// A lock states its mode: the built-in one is written out with it.
	if (patch.locked && patch.mode === undefined && view.mode === null) patch.mode = cell.mode ?? view.inherited.mode;
	return patch;
}

/** The PATCH for the edits, holding only what changed; `null` for none. */
export function patchOf(saved: Saved, draft: Draft): Patch | null {
	const { policy, place } = saved;
	const checks = policy.checks.flatMap((view) => {
		const cell = draft.checks[checkKey(view)];
		return (cell && checkPatch(saved, view, cell)) ?? [];
	});
	const injection = same(place, draft.threshold, policy.injection.threshold, policy.injection.inherited_threshold)
		? null
		: { threshold: draft.threshold };
	const pii: NonNullable<Patch['pii']> = {};
	const { inherited } = policy.pii;
	if (!sameTypes(saved, draft.pii)) pii.entities = draft.pii.entities;
	if (!same(place, draft.pii.threshold, policy.pii.threshold, inherited.threshold)) pii.threshold = draft.pii.threshold;
	if (!same(place, draft.pii.redaction_placeholder, policy.pii.redaction_placeholder, inherited.redaction_placeholder)) {
		pii.redaction_placeholder = draft.pii.redaction_placeholder;
	}
	const anyPii = Object.keys(pii).length > 0;
	if (checks.length === 0 && !injection && !anyPii) return null;
	return { checks, injection, pii: anyPii ? pii : null };
}

/** What the save bar says is not saved: "2 checks, sensitivity". */
export function changesText(patch: Patch): string {
	const parts: string[] = [];
	const checks = patch.checks?.length ?? 0;
	if (checks > 0) parts.push(`${checks} check${checks === 1 ? '' : 's'}`);
	if (patch.injection || patch.pii?.threshold !== undefined) parts.push('sensitivity');
	if (patch.pii?.entities !== undefined) parts.push('what to find');
	if (patch.pii?.redaction_placeholder !== undefined) parts.push('mask text');
	return parts.join(', ');
}

/** Why the draft cannot be saved, or `null`. */
export function draftProblem(patch: Patch | null): string | null {
	const mask = patch?.pii?.redaction_placeholder;
	if (typeof mask === 'string' && !mask.includes('{entity}')) {
		return 'Keep {entity} in the text: it becomes the type that was found.';
	}
	return null;
}

/** Why an edited check cannot be asked, or `null`: a question that is on has
 *  nobody to answer it, or a decision model has no probability to go by. */
export function askProblem(saved: Saved, draft: Draft, all: readonly DetectorName[]): string | null {
	for (const view of saved.policy.checks) {
		const cell = draft.checks[checkKey(view)];
		if (!cell || !checkPatch(saved, view, cell)) continue;
		const { label } = checkWords(view);
		const from = cell.steps?.[0]?.flag_from;
		if (isDecisionModel(cell.steps?.length === 1 ? cell.steps[0].detector_id : null, all) && !(typeof from === 'number' && from >= 0 && from <= 1)) {
			return `${label}: enter the probability from which the answer counts, from 0 to 1.`;
		}
		const settled = view.floor ? view.effective_steps : cell.steps?.length ? cell.steps : view.inherited_steps;
		if (questionOf(view.kind) !== null && runs(view, cell).mode !== 'off' && settled.length === 0) {
			return `${label}: choose the decision model that answers the question.`;
		}
	}
	return null;
}

/** Whether a personal-information check runs with nothing to look for. A lock
 *  brings the Default's types, so a held profile is never said to find nothing. */
export function findsNothing(saved: Saved, draft: Draft): boolean {
	const rows = saved.policy.checks.filter((c) => c.kind === 'pii');
	if ((draft.pii.entities ?? saved.policy.pii.inherited.entities).length > 0) return false;
	if (rows.some((c) => c.floor)) return false;
	return rows.some((c) => runs(c, draft.checks[checkKey(c)] ?? cellOf(c)).mode !== 'off');
}

/** Whether a check that is on looks for none of the chosen types: the one of
 *  tool-call arguments knows only some of them. With no type chosen at all it
 *  is {@link findsNothing}'s to say. */
export function looksForNoneOf(saved: Saved, draft: Draft, view: CheckView): boolean {
	const { policy } = saved;
	if (view.check !== 'tool_arguments' || runs(view, draft.checks[checkKey(view)] ?? cellOf(view)).mode === 'off') return false;
	const chosen = [...(draft.pii.entities ?? policy.pii.inherited.entities), ...heldEntities(policy.pii, draft.pii)];
	return chosen.length > 0 && !chosen.some((type) => policy.pii_argument_entity_types.includes(type));
}

/** The checks that would start to act, and those newly locked. */
export function saveWarnings(saved: Saved, draft: Draft): { enforces: CheckView[]; locks: CheckView[] } {
	const cell = (c: CheckView) => draft.checks[checkKey(c)] ?? cellOf(c);
	const { checks } = saved.policy;
	return {
		enforces: checks.filter((c) => c.effective.mode !== 'enforce' && runs(c, cell(c)).mode === 'enforce'),
		locks: saved.place === 'default' ? checks.filter((c) => !c.locked && cell(c).locked) : [],
	};
}

function listed(names: string[]): string {
	return names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/** The question asked before a save that starts to act or to lock; `null` when
 *  there is nothing to ask. */
export function confirmText(saved: Saved, draft: Draft): { title: string; message: string } | null {
	const { enforces, locks } = saveWarnings(saved, draft);
	if (enforces.length === 0 && locks.length === 0) return null;
	const isLocked = (c: CheckView) => saved.place === 'default' && (draft.checks[checkKey(c)] ?? cellOf(c)).locked;
	const where = `in every workspace that uses this profile${saved.place === 'default' ? ', and in every profile that follows it' : ''}`;
	// A lock carries the mode past the profile, whether it is new or not.
	const everywhere = 'in every workspace, whatever its profile and also when its guardrail is Off, except the Agent workspace';
	// Every check acts on the text it reads, save this one: it refuses the call.
	const refuses = (c: CheckView) => c.check === 'tool_arguments';
	const parts: string[] = [];
	for (const [held, reach] of [[false, where], [true, everywhere]] as const) {
		const these = enforces.filter((c) => isLocked(c) === held);
		const names = (kind: Kind) => listed(these.filter((c) => c.kind === kind && !refuses(c)).map((c) => checkWords(c).label));
		const injection = names('injection');
		const pii = names('pii');
		const asked = listed([...new Set(these.filter((c) => questionOf(c.kind) !== null).map((c) => checkWords(c).label))]);
		if (injection) parts.push(`${injection} will be withheld when they are flagged, ${reach}.`);
		if (pii) parts.push(`Personal information in ${pii} will be masked, ${reach}.`);
		if (asked) {
			parts.push(
				`${asked} will be withheld when the answer to a question counts, ${reach}. A model can be wrong about a question: look first at what it finds in Observe.`,
			);
		}
		if (these.some(refuses)) {
			parts.push(`A call to an MCP server will be refused when its arguments hold a payment, bank or identity number, ${reach}.`);
		}
	}
	const lockTitle = `Lock ${locks.length} check${locks.length === 1 ? '' : 's'}?`;
	if (locks.length > 0) {
		parts.push(
			`${enforces.length > 0 ? `${lockTitle} ` : ''}Every other profile will use at least these settings. No workspace can turn its guardrail Off, except the Agent workspace.`,
		);
		if (locks.some((c) => questionOf(c.kind) === null)) parts.push('It also sets the lowest sensitivity for every check of this kind.');
	}
	return { title: enforces.length > 0 ? 'Start enforcing?' : lockTitle, message: parts.join(' ') };
}

/** The edits put over what the server now holds, after a refused save. An edit
 *  that a new lock does not allow is dropped; so is one that its profile's new
 *  place has no room for (a lock off the Default, "follow" off a Layered one). */
export function rebase(draft: Draft, was: Saved, fresh: Saved): Draft {
	const next = draftOf(fresh.policy);
	const follows = fresh.place === 'layered';
	const old = new Map(was.policy.checks.map((c) => [checkKey(c), c]));
	for (const view of fresh.policy.checks) {
		const key = checkKey(view);
		const [mine, before, cell, floor] = [draft.checks[key], old.get(key), next.checks[key], view.floor];
		if (!mine || !before) continue;
		if (!same(was.place, mine.mode, before.mode, before.inherited.mode)) {
			const allowed = mine.mode === null ? follows : atLeast(MODES, mine.mode, floor?.mode) === mine.mode;
			if (allowed) cell.mode = mine.mode;
		}
		if (!same(was.place, mine.on_error, before.on_error, before.inherited.on_error)) {
			const allowed = mine.on_error === null ? follows : atLeast(ON_ERRORS, mine.on_error, floor?.on_error) === mine.on_error;
			if (allowed) cell.on_error = mine.on_error;
		}
		// A lock allows no other pick, and always the removal of one.
		if (!sameSteps(mine.steps, before.steps) && (!floor || mine.steps === null)) cell.steps = mine.steps;
		if (fresh.place === 'default') {
			if (was.place === 'default' && mine.locked !== before.locked) cell.locked = mine.locked;
			if (cell.locked && !canLock(view, cell)) {
				// Off and locked cannot both hold: the server's pair stays.
				Object.assign(cell, cellOf(view));
			}
		}
	}
	const keep = <T>(value: T | null, before: T | null, inherited: T): boolean =>
		!same(was.place, value, before, inherited) && (value !== null || follows);
	const { injection, pii } = was.policy;
	if (keep(draft.threshold, injection.threshold, injection.inherited_threshold)) next.threshold = draft.threshold;
	if (keep(draft.pii.threshold, pii.threshold, pii.inherited.threshold)) next.pii.threshold = draft.pii.threshold;
	if (keep(draft.pii.redaction_placeholder, pii.redaction_placeholder, pii.inherited.redaction_placeholder)) {
		next.pii.redaction_placeholder = draft.pii.redaction_placeholder;
	}
	if (!sameTypes(was, draft.pii) && (draft.pii.entities !== null || follows)) {
		next.pii.entities = draft.pii.entities && [...draft.pii.entities];
	}
	return next;
}

// ── Beside the page ──────────────────────────────────────────────────────

/** Why a workspace cannot turn its guardrail Off, or `undefined` where it can:
 *  no lock on the Default, or the Agent workspace, which no lock holds. */
export function offRefusal(profiles: readonly { is_default: boolean; locked?: boolean }[], role: string | undefined): string | undefined {
	if (role === 'agent' || !profiles.some((p) => p.is_default && p.locked)) return undefined;
	return 'Off is not available: the Default profile locks at least one check.';
}
