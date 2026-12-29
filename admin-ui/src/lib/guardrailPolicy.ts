/**
 * What the guardrail profile page shows and sends: for each text, a line per
 * detector that reads it, the values the Default's locks leave open, and the
 * smallest PATCH for the edits. A lock is applied by the server alone; here it
 * only narrows what is offered.
 */
import { m } from '#lib/paraglide/messages.js';
import type { components } from '#lib/generated/api-types.js';

type Schemas = components['schemas'];
export type Policy = Schemas['GuardrailPolicyResponse'];
export type CheckView = Schemas['GuardrailCheckView'];
export type Checkpoint = Schemas['Checkpoint'];
export type DetectorKind = Schemas['DetectorKind'];
export type Mode = Schemas['CheckMode'];
export type OnError = Schemas['GuardrailFailMode'];
export type Level = Schemas['FindingLevel'];
export type Check = Schemas['Check'];
export type Patch = Schemas['UpdateGuardrailPolicyRequest'];
type CheckPatch = Schemas['GuardrailCheckPatch'];
type NamedDetector = Pick<Schemas['DetectorResponse'], 'id' | 'name' | 'kind'>;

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

/** The values of one detector on one text; `null` is "no value of its own". */
type Values = { [K in keyof Check]: Check[K] | null };
/** One line while it is edited. */
export type Cell = Values & { locked: boolean };
export type PiiDraft = { entities: string[] | null; threshold: number | null; redaction_placeholder: string | null };
export type Draft = {
	checks: Record<string, Cell>;
	/** The lines that are not saved yet. */
	added: CheckView[];
	pii: PiiDraft;
};

type Option<T extends string> = { value: T; label: string };

const FIELDS = ['mode', 'on_error', 'level', 'notify', 'spotlight'] as const satisfies readonly (keyof Check)[];
const NOTHING: Cell = { mode: null, on_error: null, level: null, notify: null, spotlight: null, locked: false };

// ── The texts ────────────────────────────────────────────────────────────

/** What a text is called, which detectors can read it, and what Block does to
 *  it, as a sentence: for personal information, and for any other detector. */
type TextInfo = { label: string; help: string; takes: readonly DetectorKind[]; block?: string; mask?: string };

/** Every text a detector can read, in the order of the page. */
export const CHECK_INFO: Record<Checkpoint, TextInfo> = {
	user_messages: {
		get label() { return m.guardrail_text_user_messages(); },
		get help() { return m.guardrail_text_user_messages_help(); },
		takes: ['classifier', 'question', 'pii'],
		get block() { return m.guardrail_block_user_messages(); },
		get mask() { return m.guardrail_mask(); },
	},
	client_tool_results: {
		get label() { return m.guardrail_text_client_tool_results(); },
		get help() { return m.guardrail_text_client_tool_results_help(); },
		takes: ['classifier', 'question'],
		get block() { return m.guardrail_block_text(); },
	},
	mcp_results: {
		get label() { return m.guardrail_text_mcp_results(); },
		get help() { return m.guardrail_text_mcp_results_help(); },
		takes: ['classifier', 'question'],
		get block() { return m.guardrail_block_mcp_results(); },
	},
	web_pages: {
		get label() { return m.guardrail_text_web_pages(); },
		get help() { return m.guardrail_text_web_pages_help(); },
		takes: ['classifier', 'question'],
		get block() { return m.guardrail_block_web_pages(); },
	},
	agent_content: {
		get label() { return m.guardrail_text_agent_content(); },
		get help() { return m.guardrail_text_agent_content_help(); },
		takes: ['classifier', 'question', 'pii'],
		get block() { return m.guardrail_block_agent_content(); },
		get mask() { return m.guardrail_mask_streamed(); },
	},
	tool_descriptions: {
		get label() { return m.guardrail_text_tool_descriptions(); },
		get help() { return m.guardrail_text_tool_descriptions_help(); },
		takes: ['classifier'],
		get block() { return m.guardrail_block_tool_descriptions(); },
	},
	tool_calls: {
		get label() { return m.guardrail_text_tool_calls(); },
		get help() { return m.guardrail_text_tool_calls_help(); },
		takes: ['question'],
	},
	tool_arguments: {
		get label() { return m.guardrail_text_tool_arguments(); },
		get help() { return m.guardrail_text_tool_arguments_help(); },
		takes: ['pii'],
		get mask() { return m.guardrail_mask_tool_arguments(); },
	},
	model_responses: {
		get label() { return m.guardrail_text_model_responses(); },
		get help() { return m.guardrail_text_model_responses_help(); },
		takes: ['pii'],
		get mask() { return m.guardrail_mask_streamed(); },
	},
};
export const TEXTS = Object.keys(CHECK_INFO) as Checkpoint[];

/** The name of a text, or its raw one when this console does not know it. */
export function checkLabel(check: string): string {
	return Object.hasOwn(CHECK_INFO, check) ? CHECK_INFO[check as Checkpoint].label : check;
}

// ── The detectors ────────────────────────────────────────────────────────

export function piiName(): string {
	return m.guardrail_pii_name();
}
/** Its id in a result: one in every organisation. */
export const PII_DETECTOR = '00000000-0000-4000-8000-000000000911';
export const KIND_NAME: Record<DetectorKind, string> = {
	get question() { return m.guardrail_kind_question(); },
	get classifier() { return m.guardrail_kind_classifier(); },
	get pii() { return m.common_built_in(); },
};

type Kinded = Pick<CheckView, 'kind'>;

export function kindOf(view: Kinded): DetectorKind {
	if (view.kind === 'pii') return 'pii';
	return view.kind.startsWith('question:') ? 'question' : 'classifier';
}

/** The id of the detector a line names; `null` for the built-in one. */
export function detectorId(view: Kinded): string | null {
	return view.kind === 'pii' ? null : view.kind.slice(view.kind.indexOf(':') + 1);
}

export function detectorName(view: Pick<CheckView, 'kind' | 'detector'>): string {
	return view.kind === 'pii' ? piiName() : (view.detector ?? m.guardrail_deleted_detector());
}

// ── Words ────────────────────────────────────────────────────────────────

export const MODE_NAME: Record<Mode, string> = {
	get off() { return m.common_off(); },
	get observe() { return m.common_observe(); },
	get enforce() { return m.guardrail_mode_block(); },
};
export const LEVEL_NAME: Record<Level, string> = {
	get minor() { return m.guardrail_level_minor(); },
	get major() { return m.guardrail_level_major(); },
};
const ON_ERROR_NAME: Record<OnError, string> = {
	get open() { return m.guardrail_unanswered_send(); },
	get closed() { return m.guardrail_unanswered_stop(); },
};
const YES_NO: Record<'true' | 'false', string> = {
	get true() { return m.common_on(); },
	get false() { return m.common_off(); },
};

// In order of strictness: a lock leaves open its own value and those after it.
const MODES: readonly Mode[] = ['off', 'observe', 'enforce'];
const ON_ERRORS: readonly OnError[] = ['open', 'closed'];
const LEVELS: readonly Level[] = ['minor', 'major'];

export function followLabel(now: string): string {
	return m.guardrail_follow_default({ now });
}

// ── Sensitivity ──────────────────────────────────────────────────────────

export type Band = 'low' | 'medium' | 'high';
export const BANDS: readonly Band[] = ['low', 'medium', 'high'];
export const BAND_NAME: Record<Band, string> = {
	get low() { return m.guardrail_band_low(); },
	get medium() { return m.guardrail_band_medium(); },
	get high() { return m.guardrail_band_high(); },
};

/** A more sensitive search has a lower threshold. `number` is what a band is
 *  saved as; `from` is where Low and Medium begin. */
const SENSITIVITY: { number: Record<Band, number>; from: { low: number; medium: number } } = {
	number: { low: 0.7, medium: 0.5, high: 0.4 },
	from: { low: 0.7, medium: 0.45 },
};

// A stored value is a 32-bit float: 0.7 comes back as 0.699999988.
const EPSILON = 1e-6;

export function bandOf(threshold: number): Band {
	const { from } = SENSITIVITY;
	if (threshold >= from.low - EPSILON) return 'low';
	return threshold >= from.medium - EPSILON ? 'medium' : 'high';
}

/** The threshold a picked band is saved as: the stored one while it is already
 *  in that band, so picking a band back does not round what the API set. */
export function thresholdOf(band: Band, stored: number | null): number {
	return stored !== null && bandOf(stored) === band ? stored : SENSITIVITY.number[band];
}

/** What a lock makes of the saved sensitivity for personal information, or `null`
 *  where it changes nothing a person sees. Only the server knows it, so an
 *  edited value has none. */
export function heldBand(view: { own: number | null; inherited: number; effective: number }, draft: number | null): Band | null {
	if (draft !== view.own) return null;
	const held = bandOf(view.effective);
	return held === bandOf(view.own ?? view.inherited) ? null : held;
}

/** The types the lock adds to the saved ones, less those the draft has. */
export function heldEntities(pii: Policy['pii'], draft: PiiDraft): string[] {
	const own = pii.entities ?? pii.inherited.entities;
	const chosen = draft.entities ?? pii.inherited.entities;
	return pii.effective.entities.filter((e) => !own.includes(e) && !chosen.includes(e));
}

// ── Reading ──────────────────────────────────────────────────────────────

export function checkKey(view: Pick<CheckView, 'check' | 'kind'>): string {
	return `${view.kind}@${view.check}`;
}

function cellOf(view: CheckView): Cell {
	const { mode, on_error, level, notify, spotlight, locked } = view;
	return { mode, on_error, level, notify, spotlight, locked };
}

export function draftOf(policy: Policy): Draft {
	const { entities, threshold, redaction_placeholder } = policy.pii;
	return {
		checks: Object.fromEntries(policy.checks.map((c) => [checkKey(c), cellOf(c)])),
		added: [],
		pii: { entities: entities && [...entities], threshold, redaction_placeholder },
	};
}

function atLeast<T>(order: readonly T[], value: T, floor: T | undefined): T {
	return floor !== undefined && order.indexOf(floor) > order.indexOf(value) ? floor : value;
}

/** What each value comes to when the profile has none of its own. */
function baseOf(view: CheckView): Check {
	return view.floor ?? view.inherited;
}

/** What a line would run with, saved as `cell`. */
export function runs(view: CheckView, cell: Values): Check {
	const { floor } = view;
	const base = baseOf(view);
	return {
		mode: atLeast(MODES, cell.mode ?? base.mode, floor?.mode),
		on_error: atLeast(ON_ERRORS, cell.on_error ?? base.on_error, floor?.on_error),
		level: atLeast(LEVELS, cell.level ?? base.level, floor?.level),
		notify: cell.notify ?? base.notify,
		spotlight: cell.spotlight ?? base.spotlight,
	};
}

/** The Default runs this line, and the profile takes from it the values it does
 *  not own: by being Layered, or because the Default locks it. */
export function follows(saved: Saved, view: CheckView): boolean {
	return view.floor !== null || (saved.place === 'layered' && view.inherited.mode !== 'off');
}

/** The profile owns a value of the line. */
export function owns(cell: Cell): boolean {
	return FIELDS.some((field) => cell[field] !== null);
}

/** Whether the profile has something to say of a line. A search for personal
 *  information that is Off is one that is not there. */
function isShown(saved: Saved, view: CheckView, cell: Cell): boolean {
	if (follows(saved, view)) return true;
	return kindOf(view) === 'pii' ? runs(view, cell).mode !== 'off' : owns(cell);
}

/** The lines of one text: the detectors that read it here. */
export function linesOf(saved: Saved, draft: Draft, text: Checkpoint): CheckView[] {
	return [...saved.policy.checks, ...draft.added]
		.filter((view) => view.check === text && isShown(saved, view, draft.checks[checkKey(view)]))
		.sort((a, b) => Number(kindOf(a) === 'pii') - Number(kindOf(b) === 'pii') || detectorName(a).localeCompare(detectorName(b)));
}

// ── Adding and removing ──────────────────────────────────────────────────

/** A detector that can be added to a text. */
export type Addable = { kind: string; name: string; type: DetectorKind };

/** The detectors that can read a text and do not yet, the built-in one last. */
export function addable(saved: Saved, draft: Draft, text: Checkpoint, detectors: readonly NamedDetector[]): Addable[] {
	const there = new Set(linesOf(saved, draft, text).map((view) => view.kind));
	const { takes } = CHECK_INFO[text];
	const all: Addable[] = [
		...detectors.map((d) => ({ kind: `${d.kind}:${d.id}`, name: d.name, type: d.kind })),
		{ kind: 'pii', name: piiName(), type: 'pii' },
	];
	return all.filter((d) => takes.includes(d.type) && !there.has(d.kind));
}

/** Put a detector on a text: it starts by recording what it finds, and tells
 *  nobody. */
export function addTo(saved: Saved, draft: Draft, text: Checkpoint, detector: Addable): void {
	const key = checkKey({ check: text, kind: detector.kind });
	const known = [...saved.policy.checks, ...draft.added].some((view) => checkKey(view) === key);
	if (!known) {
		const inherited: Check = {
			mode: 'off', on_error: 'open',
			level: detector.type === 'classifier' ? 'major' : 'minor', notify: false, spotlight: false,
		};
		draft.added.push({
			...NOTHING, check: text, kind: detector.kind, detector: detector.name, inherited, floor: null, effective: inherited,
		});
	}
	draft.checks[key] = { ...NOTHING, mode: 'observe', spotlight: takesSpotlight({ check: text, kind: detector.kind }) ? true : null };
}

/** Take a detector off a text. A line the Default runs is not the profile's to
 *  take off: it is switched Off, where no lock holds it. */
export function removeFrom(draft: Draft, view: CheckView): void {
	const key = checkKey(view);
	const at = draft.added.findIndex((added) => checkKey(added) === key);
	if (at >= 0) {
		draft.added.splice(at, 1);
		delete draft.checks[key];
		return;
	}
	draft.checks[key] = { ...NOTHING, mode: view.inherited.mode === 'off' ? null : 'off' };
}

// ── What a line offers ───────────────────────────────────────────────────

/** A tool call is only recorded: nothing stops it. */
function onlyRecords(view: Pick<CheckView, 'check'>): boolean {
	return view.check === 'tool_calls';
}

export function takesSpotlight(view: Pick<CheckView, 'check' | 'kind'>): boolean {
	return kindOf(view) === 'classifier' && view.check === 'web_pages';
}

export type LineView = {
	mode: Mode | Follow;
	modes: Option<Mode | Follow>[];
	level: Level | Follow;
	levels: Option<Level | Follow>[];
	onError: OnError | Follow;
	/** Empty where nothing can go unread, or nothing is stopped for it. */
	onErrors: Option<OnError | Follow>[];
	/** What Follow means for each of the two yes-or-no values; `null` where the
	 *  profile has nobody to follow. */
	follow: { notify: string; spotlight: string } | null;
	/** What the gateway would run, the lock included. */
	runs: Check;
	/** The Default locks this line. */
	held: boolean;
	/** What the lock makes of the weaker values of the profile's own. */
	note: string | null;
	/** What each mode does here, in one sentence. */
	about: string;
};

function aboutModes(view: CheckView): string {
	if (onlyRecords(view)) return m.guardrail_tool_call_observed();
	const info = Object.hasOwn(CHECK_INFO, view.check) ? CHECK_INFO[view.check] : null;
	const block = kindOf(view) === 'pii' ? info?.mask : info?.block;
	return [m.guardrail_observe_records(), block].filter(Boolean).join(' ');
}

export function lineView(saved: Saved, view: CheckView, cell: Cell): LineView {
	const following = follows(saved, view);
	const { floor } = view;
	const base = baseOf(view);
	const now = runs(view, cell);
	const canStop = !onlyRecords(view);
	// Off is offered over a line the Default runs. Any other is taken off the text.
	const canBeOff = !floor && !cell.locked && (following || now.mode === 'off');
	const options = <T extends string>(order: readonly T[], names: Record<T, string>, least: T | undefined, inherited: T): Option<T | Follow>[] => [
		...(following ? [{ value: FOLLOW, label: followLabel(names[inherited]) } as const] : []),
		...order.slice(least === undefined ? 0 : order.indexOf(least)).map((value) => ({ value, label: names[value] })),
	];
	const modes = options(MODES, MODE_NAME, floor?.mode, base.mode).filter((o) => (o.value !== 'off' || canBeOff) && (o.value !== 'enforce' || canStop));
	const onErrors = kindOf(view) === 'pii' || !canStop || now.mode !== 'enforce' ? [] : options(ON_ERRORS, ON_ERROR_NAME, floor?.on_error, base.on_error);
	const shown = <T extends string>(own: T | null, value: T): T | Follow => (following && own === null ? FOLLOW : value);

	const weaker: string[] = [];
	const raised = (name: string, own: string | null, held: string) => {
		if (floor && own !== null && own !== held) weaker.push(m.guardrail_lock_raises({ name, own, held }));
	};
	raised(m.common_mode(), cell.mode && MODE_NAME[cell.mode], MODE_NAME[now.mode]);
	raised(m.guardrail_level(), cell.level && LEVEL_NAME[cell.level], LEVEL_NAME[now.level]);
	if (onErrors.length > 0) raised(m.guardrail_without_answer(), cell.on_error && ON_ERROR_NAME[cell.on_error], ON_ERROR_NAME[now.on_error]);
	return {
		mode: shown(cell.mode, now.mode),
		modes,
		level: shown(cell.level, now.level),
		levels: options(LEVELS, LEVEL_NAME, floor?.level, base.level),
		onError: shown(cell.on_error, now.on_error),
		onErrors,
		follow: following
			? {
					notify: followLabel(YES_NO[`${base.notify}`]),
					spotlight: followLabel(YES_NO[`${base.spotlight}`]),
				}
			: null,
		runs: now,
		held: floor !== null,
		note: weaker.length > 0 ? weaker.join(' ') : null,
		about: aboutModes(view),
	};
}

// ── Saving ───────────────────────────────────────────────────────────────

/** Whether two own values are the same choice. Only a Layered profile tells
 *  "no value" from a value equal to what it would inherit. */
function same<T>(place: Place, a: T | null, b: T | null, inherited: T): boolean {
	return place === 'layered' ? a === b : (a ?? inherited) === (b ?? inherited);
}

/** The same, of a value of a line. A detector with no value of its own is not on
 *  the text, whatever the place: that is not the choice of what it would inherit. */
function sameOwn<K extends keyof Check>(place: Place, view: CheckView, field: K, a: Values[K], b: Values[K]): boolean {
	return kindOf(view) === 'pii' ? same<Check[K]>(place, a, b, view.inherited[field]) : a === b;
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
	const take = <K extends keyof Check>(field: K) => {
		if (!sameOwn(saved.place, view, field, cell[field], view[field])) (patch as Partial<Values>)[field] = cell[field];
	};
	FIELDS.forEach(take);
	if (saved.place === 'default' && cell.locked !== view.locked) patch.locked = cell.locked;
	if (Object.keys(patch).length === 2) return null;
	// A lock states its mode: the built-in one is written out with it.
	if (patch.locked && patch.mode === undefined && view.mode === null) patch.mode = cell.mode ?? view.inherited.mode;
	return patch;
}

/** The PATCH for the edits, holding only what changed; `null` for none. */
export function patchOf(saved: Saved, draft: Draft): Patch | null {
	const { policy, place } = saved;
	const checks = [...policy.checks, ...draft.added].flatMap((view) => {
		const cell = draft.checks[checkKey(view)];
		return (cell && checkPatch(saved, view, cell)) ?? [];
	});
	const pii: NonNullable<Patch['pii']> = {};
	const { inherited } = policy.pii;
	if (!sameTypes(saved, draft.pii)) pii.entities = draft.pii.entities;
	if (!same(place, draft.pii.threshold, policy.pii.threshold, inherited.threshold)) pii.threshold = draft.pii.threshold;
	if (!same(place, draft.pii.redaction_placeholder, policy.pii.redaction_placeholder, inherited.redaction_placeholder)) {
		pii.redaction_placeholder = draft.pii.redaction_placeholder;
	}
	const anyPii = Object.keys(pii).length > 0;
	if (checks.length === 0 && !anyPii) return null;
	return { checks, pii: anyPii ? pii : null };
}

/** What the save bar says is not saved: "User messages, what to find". */
export function changesText(patch: Patch): string {
	const parts = [...new Set((patch.checks ?? []).map((c) => checkLabel(c.check)))];
	if (patch.pii?.entities !== undefined) parts.push(m.guardrail_change_entities());
	if (patch.pii?.threshold !== undefined) parts.push(m.guardrail_change_sensitivity());
	if (patch.pii?.redaction_placeholder !== undefined) parts.push(m.guardrail_change_mask_text());
	return parts.join(', ');
}

/** Why the values for personal information cannot be saved, or `null`. */
export function piiProblem(pii: PiiDraft): string | null {
	const mask = pii.redaction_placeholder;
	return mask !== null && !mask.includes('{entity}') ? m.guardrail_mask_text_problem({ entity: '{entity}' }) : null;
}

/** Why a search for personal information that is on finds nothing on this text, or
 *  `null`. A lock brings the Default's types, so a held profile looks for those too. */
export function whyFindsNothing(saved: Saved, draft: Draft, view: CheckView): string | null {
	const { policy } = saved;
	if (kindOf(view) !== 'pii' || runs(view, draft.checks[checkKey(view)] ?? cellOf(view)).mode === 'off') return null;
	const chosen = [...(draft.pii.entities ?? policy.pii.inherited.entities), ...heldEntities(policy.pii, draft.pii)];
	if (chosen.length === 0) return m.guardrail_no_type_chosen();
	const looks = view.check !== 'tool_arguments' || chosen.some((type) => policy.pii_argument_entity_types.includes(type));
	return looks ? null : m.guardrail_no_type_here();
}

function listed(names: string[]): string {
	return names.length < 2 ? names.join('') : m.guardrail_list_and({ first: names.slice(0, -1).join(', '), last: names[names.length - 1] });
}

/** The question asked before a save that starts to act or to lock; `null` when
 *  there is nothing to ask. */
export function confirmText(saved: Saved, draft: Draft): { title: string; message: string } | null {
	const views = [...saved.policy.checks, ...draft.added];
	const cell = (view: CheckView) => draft.checks[checkKey(view)] ?? cellOf(view);
	const blocks = views.filter((view) => view.effective.mode !== 'enforce' && runs(view, cell(view)).mode === 'enforce');
	const locks = saved.place === 'default' ? views.filter((view) => !view.locked && cell(view).locked) : [];
	if (blocks.length === 0 && locks.length === 0) return null;
	const where = saved.place === 'default' ? m.guardrail_reach_default() : m.guardrail_reach_profile();
	// A lock carries the mode past the profile, whether it is new or not.
	const everywhere = m.guardrail_reach_locked();
	const texts = (of: CheckView[]) => listed([...new Set(of.map((view) => checkLabel(view.check)))]);
	const parts: string[] = [];
	for (const [held, reach] of [[false, where], [true, everywhere]] as const) {
		const these = blocks.filter((view) => (saved.place === 'default' && cell(view).locked) === held);
		const pii = these.filter((view) => kindOf(view) === 'pii');
		const others = these.filter((view) => kindOf(view) !== 'pii');
		const masks = pii.filter((view) => view.check !== 'tool_arguments');
		if (others.length > 0) {
			const named = new Set(others.map((view) => m.guardrail_quoted_name({ name: detectorName(view) })));
			const names = listed([...named]);
			const stops = { names, texts: texts(others), reach };
			parts.push(named.size === 1 ? m.guardrail_confirm_stops_one(stops) : m.guardrail_confirm_stops_other(stops));
		}
		if (masks.length > 0) parts.push(m.guardrail_confirm_masks({ texts: texts(masks), reach }));
		if (masks.length < pii.length) {
			parts.push(m.guardrail_confirm_refuses({ reach }));
		}
	}
	const lockTitle = locks.length === 1 ? m.guardrail_lock_title_one() : m.guardrail_lock_title_other({ count: locks.length });
	if (locks.length > 0) {
		if (blocks.length > 0) parts.push(lockTitle);
		parts.push(m.guardrail_lock_effect());
		if (locks.some((view) => kindOf(view) === 'pii')) parts.push(m.guardrail_lock_effect_pii());
	}
	return { title: blocks.length > 0 ? m.guardrail_confirm_title() : lockTitle, message: parts.join(' ') };
}

/** Whether a value of the profile's own is one the lock allows. */
function allowed(floor: Check | null, view: CheckView, field: keyof Check, cell: Values): boolean {
	return !floor || cell[field] === null || runs(view, { ...NOTHING, [field]: cell[field] })[field] === cell[field];
}

/** The edits put over what the server now holds, after a refused save. An edit
 *  that a new lock does not allow is dropped; so is one that its profile's new
 *  place has no room for (a lock off the Default, "follow" off a Layered one). */
export function rebase(draft: Draft, was: Saved, fresh: Saved): Draft {
	const next = draftOf(fresh.policy);
	const layered = fresh.place === 'layered';
	const now = new Set(fresh.policy.checks.map(checkKey));
	// A line that another administrator added meanwhile is no longer a new one.
	next.added = draft.added.filter((view) => !now.has(checkKey(view)));
	for (const view of next.added) next.checks[checkKey(view)] = { ...draft.checks[checkKey(view)] };
	const old = new Map([...was.policy.checks, ...draft.added].map((c) => [checkKey(c), c]));
	for (const view of fresh.policy.checks) {
		const key = checkKey(view);
		const [mine, before, cell] = [draft.checks[key], old.get(key), next.checks[key]];
		if (!mine || !before) continue;
		const take = <K extends keyof Check>(field: K) => {
			if (sameOwn(was.place, before, field, mine[field], before[field])) return;
			// A detector is taken off a text of a profile of any place.
			if (mine[field] === null && !layered && kindOf(view) === 'pii') return;
			if (allowed(view.floor, view, field, mine)) (cell as Values)[field] = mine[field];
		};
		FIELDS.forEach(take);
		if (fresh.place === 'default') {
			if (was.place === 'default' && mine.locked !== before.locked) cell.locked = mine.locked;
			// Off and locked cannot both hold: the server's pair stays.
			if (cell.locked && runs(view, cell).mode === 'off') Object.assign(cell, cellOf(view));
		}
	}
	const keep = <T>(value: T | null, before: T | null, inherited: T): boolean =>
		!same(was.place, value, before, inherited) && (value !== null || layered);
	const { pii } = was.policy;
	if (keep(draft.pii.threshold, pii.threshold, pii.inherited.threshold)) next.pii.threshold = draft.pii.threshold;
	if (keep(draft.pii.redaction_placeholder, pii.redaction_placeholder, pii.inherited.redaction_placeholder)) {
		next.pii.redaction_placeholder = draft.pii.redaction_placeholder;
	}
	if (!sameTypes(was, draft.pii) && (draft.pii.entities !== null || layered)) {
		next.pii.entities = draft.pii.entities && [...draft.pii.entities];
	}
	return next;
}

// ── Beside the page ──────────────────────────────────────────────────────

/** Why a workspace cannot turn its guardrail Off, or `undefined` where it can:
 *  no lock on the Default, or the Agent workspace, which no lock holds. */
export function offRefusal(profiles: readonly { is_default: boolean; locked?: boolean }[], role: string | undefined): string | undefined {
	if (role === 'agent' || !profiles.some((p) => p.is_default && p.locked)) return undefined;
	return m.guardrail_off_refusal();
}
