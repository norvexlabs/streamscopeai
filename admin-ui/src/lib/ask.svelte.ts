/** One question before a risky action, asked where the action is written:
 *  `if (!(await ask({ title, message, confirmLabel, destructive: true }))) return;`
 *  Drawn by the root layout's `<AskHost>` as a `<ConfirmDialog>`. */
export interface Question {
	title: string;
	/** Names the thing and what is lost. */
	message: string;
	confirmLabel: string;
	destructive?: boolean;
	/** For a loss of many things: the text to type first. */
	requireText?: string;
}

class Asker {
	question = $state<Question | null>(null);
	#answer: ((yes: boolean) => void) | null = null;

	/** A second question replaces the first, which is then answered "no". */
	ask(question: Question): Promise<boolean> {
		this.settle(false);
		this.question = question;
		return new Promise((resolve) => (this.#answer = resolve));
	}

	settle(yes: boolean): void {
		const answer = this.#answer;
		this.#answer = null;
		this.question = null;
		answer?.(yes);
	}
}

export const asker = new Asker();
export const ask = (question: Question): Promise<boolean> => asker.ask(question);
