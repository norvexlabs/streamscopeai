/**
 * The tenant's detectors as the console edits and names them: a question to a
 * decision model, or a classifier. What a form sends, who uses one, and why it
 * does not read. The server decides each again.
 */
import type { components } from '#lib/generated/api-types.js';
import { checkLabel } from './guardrailPolicy.js';
import { VENDORS, credentialApplies, credentialBody, isVendor, type ClassifierProtocol } from './guardrail-vendors.js';
import { blankQuestion, isLimit, LIMIT_RULE, MAX_NAME, questionBody, questionFormOf, questionProblem, typed, type QuestionForm } from './questions.js';

type Schemas = components['schemas'];
export type Detector = Schemas['DetectorResponse'];
type Classifier = Schemas['ClassifierSettings'];
type Body = Schemas['CreateDetectorRequest'];

export type ClassifierForm = {
	/** Empty until one is chosen: a stored one that this version does not know. */
	protocol: ClassifierProtocol | '';
	url: string;
	model: string;
	timeoutMs: number;
	maxWindows: number;
	maxWindowsContent: number;
	/** A text is a problem from this score on; `undefined` while the field is empty.
	 *  Kept, and not sent, while a hosted type is chosen: it decides by itself. */
	problemFrom: number | undefined;
	/** Typed fresh to set it: a stored credential is never shown. */
	apiKey: string;
	projectId: string;
	serviceAccount: string;
	clearCredential: boolean;
};

/** Both halves are kept while the kind changes, so changing it back loses nothing. */
export type DetectorForm = {
	name: string;
	kind: 'question' | 'classifier';
	question: QuestionForm;
	classifier: ClassifierForm;
};

const OWN_TYPES: Partial<Record<ClassifierProtocol, string>> = {
	guardrail_check: 'Classifier extension',
	openai_moderations: 'OpenAI moderations',
};

/** Every type a classifier can have, the self-hosted ones first. */
export const TYPES: readonly { value: ClassifierProtocol; label: string }[] = [
	...(Object.keys(OWN_TYPES) as ClassifierProtocol[]),
	...(Object.keys(VENDORS) as ClassifierProtocol[]),
].map((value) => ({ value, label: typeLabel(value) }));

export function typeLabel(protocol: ClassifierProtocol | null): string {
	if (protocol === null) return 'Unknown type';
	return OWN_TYPES[protocol] ?? VENDORS[protocol]?.label ?? protocol;
}

/** The form over a stored classifier, or over a new one with the server's own
 *  defaults. One of an unknown type starts with none chosen: taking one for it
 *  would send its texts, or drop its credential, on a guess. */
function classifierFormOf(saved: Classifier | null): ClassifierForm {
	return {
		protocol: saved ? (saved.protocol ?? '') : 'guardrail_check',
		url: saved?.url ?? '',
		model: saved?.model ?? '',
		timeoutMs: saved?.timeout_ms ?? 2000,
		maxWindows: saved?.max_windows ?? 6,
		maxWindowsContent: saved?.max_windows_content ?? 32,
		problemFrom: typed(saved?.problem_from ?? 0.9),
		apiKey: '',
		projectId: saved?.credential_project_id ?? '',
		serviceAccount: '',
		clearCredential: false,
	};
}

export function formOf(saved: Detector | null): DetectorForm {
	return {
		name: saved?.name ?? '',
		kind: saved?.classifier ? 'classifier' : 'question',
		question: saved?.question ? questionFormOf(saved.question) : blankQuestion(),
		classifier: classifierFormOf(saved?.classifier ?? null),
	};
}

/** Whether the stored credential still goes with what the form holds. */
function keepsCredential(form: ClassifierForm, saved: Classifier): boolean {
	if (form.protocol === '' || saved.protocol === null) return false;
	return credentialApplies({ protocol: form.protocol, url: form.url }, { protocol: saved.protocol, url: saved.url });
}

/** What the form says of the credential, before it is saved. */
export function credentialNote(form: ClassifierForm, saved: Classifier | null): string {
	if (!saved || saved.credential_state === 'absent') return 'Not set';
	if (!keepsCredential(form, saved)) return 'The stored one is for the saved type and address. Enter one for these';
	switch (saved.credential_state) {
		case 'set': return 'Set';
		case 'other_endpoint': return 'Entered for another type or address, so it is not sent. Enter it again';
		case 'unreadable': return 'Stored, but this server cannot decrypt it. Enter it again';
	}
}

/** Whether a save gives up the stored credential because the chosen type takes
 *  none: it could not be sent to it. */
export function dropsCredential(form: ClassifierForm, saved: Classifier | null): boolean {
	return form.protocol !== '' && !isVendor(form.protocol) && saved !== null && saved.credential_state !== 'absent';
}

function classifierBody(form: ClassifierForm, saved: Classifier | null): Schemas['CreateClassifier'] | null {
	if (form.protocol === '') return null;
	const hosted = isVendor(form.protocol);
	return {
		protocol: form.protocol,
		url: form.url.trim(),
		model: hosted || form.model.trim() === '' ? null : form.model.trim(),
		timeout_ms: form.timeoutMs,
		max_windows: form.maxWindows,
		max_windows_content: form.maxWindowsContent,
		problem_from: hosted ? null : form.problemFrom,
		credential: credentialBody(form.protocol, form, form.clearCredential || dropsCredential(form, saved)),
	};
}

/** The body of a create or an update; `null` while no type is chosen. */
export function detectorBody(form: DetectorForm, saved: Detector | null): Body | null {
	const name = form.name.trim();
	if (form.kind === 'question') return { name, question: questionBody(form.question) };
	const classifier = classifierBody(form.classifier, saved?.classifier ?? null);
	return classifier && { name, classifier };
}

function classifierProblem(form: ClassifierForm, saved: Classifier | null): string | null {
	if (!form.url.trim()) return 'Enter the address of the classifier';
	if (form.protocol === '') return 'Choose the type: this version does not know the saved one';
	if (!isVendor(form.protocol) && !isLimit(form.problemFrom)) return LIMIT_RULE;
	const moved = saved !== null && saved.credential_state !== 'absent' && !keepsCredential(form, saved);
	if (moved && classifierBody(form, saved)?.credential === undefined) return 'Enter the credential again: it stays with the type and address it was entered for';
	return null;
}

/** Why the form cannot be saved, or `null`. */
export function formProblem(form: DetectorForm, saved: Detector | null): string | null {
	const name = form.name.trim();
	if (!name) return 'Give the detector a name';
	if ([...name].length > MAX_NAME) return 'The name is over 100 characters';
	return form.kind === 'question' ? questionProblem(form.question) : classifierProblem(form.classifier, saved?.classifier ?? null);
}

/** A profile that uses a detector, once, with the texts it reads there. */
export type UsedIn = { id: string; name: string; texts: string[] };

export function usedIn(detector: Pick<Detector, 'used_by'>): UsedIn[] {
	const profiles = new Map<string, UsedIn>();
	for (const use of detector.used_by) {
		const profile = profiles.get(use.profile_id) ?? { id: use.profile_id, name: use.profile_name, texts: [] };
		profile.texts.push(checkLabel(use.check));
		profiles.set(use.profile_id, profile);
	}
	return [...profiles.values()];
}

/** Why a detector reads nothing where it is used, or `null`. */
export function whyNotReading(detector: Pick<Detector, 'classifier' | 'question'>): string | null {
	const { classifier, question } = detector;
	if (classifier?.unreadable) return 'Its saved settings cannot be read. Edit it and save it again.';
	if (question && !question.answer) return 'Its saved answers cannot be read. Edit it and save it again.';
	if (!question?.needs_model) return null;
	if (!question.asks) return 'It needs a decision model. It reads nothing until then.';
	return question.model
		? 'Its model is not available: the Agent workspace has no access to it, or no route serves it.'
		: 'The default decision model is not available.';
}
