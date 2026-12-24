/**
 * The tenant's detectors as the console edits and names them: what a form sends,
 * who uses one, and why it cannot be deleted. The server decides each again.
 */
import type { components } from '#lib/generated/api-types.js';
import { expertTitle } from './colormaps/experts.js';
import { checkLabel } from './guardrailPolicy.js';
import { VENDORS, credentialApplies, credentialBody, takesCredential, type ClassifierProtocol } from './guardrail-vendors.js';

type Schemas = components['schemas'];
export type Detector = Schemas['DetectorResponse'];
type Body = Schemas['CreateDetectorRequest'];

export type DetectorForm = {
	name: string;
	/** Empty until one is chosen: a stored one that this version does not know. */
	protocol: ClassifierProtocol | '';
	url: string;
	model: string;
	timeoutMs: number;
	maxWindows: number;
	maxWindowsContent: number;
	/** Typed fresh to set it: a stored credential is never shown. */
	apiKey: string;
	projectId: string;
	serviceAccount: string;
	clearCredential: boolean;
};

const OWN_TYPES: Partial<Record<ClassifierProtocol, string>> = {
	guardrail_check: 'Classifier extension',
	openai_moderations: 'OpenAI moderations',
	decision: 'Decision model',
};

/** Every type a detector can have, the self-hosted ones first. */
export const TYPES: readonly { value: ClassifierProtocol; label: string }[] = [
	...(Object.keys(OWN_TYPES) as ClassifierProtocol[]),
	...(Object.keys(VENDORS) as ClassifierProtocol[]),
].map((value) => ({ value, label: typeLabel(value) }));

export function typeLabel(protocol: ClassifierProtocol | null): string {
	if (protocol === null) return 'Unknown type';
	return OWN_TYPES[protocol] ?? VENDORS[protocol]?.label ?? protocol;
}

/** The form over a stored detector, or over a new one with the server's own
 *  defaults. A detector of an unknown type starts with none chosen: taking one
 *  for it would send its texts, or drop its credential, on a guess. */
export function formOf(saved: Detector | null): DetectorForm {
	return {
		name: saved?.name ?? '',
		protocol: saved ? (saved.protocol ?? '') : 'guardrail_check',
		url: saved?.url ?? '',
		model: saved?.model ?? '',
		timeoutMs: saved?.timeout_ms ?? 2000,
		maxWindows: saved?.max_windows ?? 6,
		maxWindowsContent: saved?.max_windows_content ?? 32,
		apiKey: '',
		projectId: saved?.credential_project_id ?? '',
		serviceAccount: '',
		clearCredential: false,
	};
}

/** Whether the stored credential still goes with what the form holds. */
function keepsCredential(form: DetectorForm, saved: Detector): boolean {
	if (form.protocol === '' || saved.protocol === null) return false;
	return credentialApplies({ protocol: form.protocol, url: form.url }, { protocol: saved.protocol, url: saved.url });
}

/** What the form says of the credential, before it is saved. */
export function credentialNote(form: DetectorForm, saved: Detector | null): string {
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
export function dropsCredential(form: DetectorForm, saved: Detector | null): boolean {
	return form.protocol !== '' && !takesCredential(form.protocol) && saved !== null && saved.credential_state !== 'absent';
}

/** The body of a create or an update; `null` while no type is chosen. */
export function detectorBody(form: DetectorForm, saved: Detector | null): Body | null {
	if (form.protocol === '') return null;
	const hosted = VENDORS[form.protocol] !== undefined;
	const drops = form.clearCredential || dropsCredential(form, saved);
	return {
		name: form.name.trim(),
		protocol: form.protocol,
		url: form.url.trim(),
		model: hosted || form.model.trim() === '' ? null : form.model.trim(),
		timeout_ms: form.timeoutMs,
		max_windows: form.maxWindows,
		max_windows_content: form.maxWindowsContent,
		credential: credentialBody(form.protocol, form, drops),
	};
}

/** Why the form cannot be saved, or `null`. */
export function formProblem(form: DetectorForm, saved: Detector | null): string | null {
	if (!form.name.trim() || !form.url.trim()) return 'A detector needs a name and an address';
	if (form.protocol === '') return 'Choose the type: this version does not know the saved one';
	const moved = saved !== null && saved.credential_state !== 'absent' && !keepsCredential(form, saved);
	if (moved && detectorBody(form, saved)?.credential === undefined) return 'Enter the credential again: it stays with the type and address it was entered for';
	return null;
}

/** Who asks a detector: "used by 2 checks". */
export function usesText(detector: Detector): string {
	const experts = detector.used_by.filter((use) => use.type === 'session_expert').length;
	const checks = detector.used_by.length - experts;
	const count = (n: number, word: string) => (n > 0 ? [`${n} ${word}${n === 1 ? '' : 's'}`] : []);
	const uses = [...count(checks, 'check'), ...count(experts, 'expert')];
	if (uses.length > 0) return `chosen for ${uses.join(' and ')}`;
	return detector.is_guardrail_default ? '' : 'not used';
}

/** Whether a detector can be the one of every check that chooses none. A check
 *  that asks a decision model says how to read its answer, so it is chosen. */
export function canBeDefault(detector: Pick<Detector, 'protocol'>): boolean {
	return detector.protocol !== 'decision';
}

/** Why a detector cannot be deleted, or `null`. */
export function whyNotDeletable(detector: Detector, all: readonly Detector[]): string | null {
	if (detector.used_by.length > 0) {
		const uses = detector.used_by.map((use) => use.type === 'session_expert'
			? `the expert ${expertTitle(use.expert)}`
			: [use.profile_name, checkLabel(use.check), use.question].filter((part) => part !== null).join(' / '));
		return `Used by: ${uses.join(', ')}. Choose another detector there first.`;
	}
	if (detector.is_guardrail_default && all.some((d) => d.id !== detector.id && canBeDefault(d))) {
		return 'This is the default detector. Make another one the default first.';
	}
	return null;
}

/** Whether there is a detector at all, and whether each one that a check asks can be
 *  read. Which checks ask nobody is the profile's to say (`unreadChecks`). */
export function detectorState(detectors: readonly Detector[] | undefined): 'set' | 'missing' | 'unreadable' | 'unknown' {
	if (!detectors) return 'unknown';
	if (detectors.length === 0) return 'missing';
	return detectors.some((d) => d.unreadable && (d.is_guardrail_default || d.used_by.length > 0)) ? 'unreadable' : 'set';
}
