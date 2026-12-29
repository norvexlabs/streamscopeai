/**
 * The light marks a message may carry, so that a sentence stays one message
 * whatever its word order in each language: `` `code` ``, `**strong**` and
 * `[text](name)`, a link whose address the page gives by name. Anything else,
 * a mark left open or a link with no address included, is plain text.
 *
 * A value put in a message is not escaped: one a person typed goes beside the
 * text in its own element, or its marks would be read too. The marks only ever
 * make those three elements, never HTML.
 */
export type RichPart =
  | { kind: 'text' | 'code' | 'strong'; text: string }
  | { kind: 'link'; text: string; href: string };

const MARKS = /`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\((\w+)\)/g;

export function richParts(text: string, links: Record<string, string> = {}): RichPart[] {
  const parts: RichPart[] = [];
  const plain = (s: string) => {
    const last = parts.at(-1);
    if (!s) return;
    if (last?.kind === 'text') last.text += s;
    else parts.push({ kind: 'text', text: s });
  };
  let at = 0;
  for (const found of text.matchAll(MARKS)) {
    plain(text.slice(at, found.index));
    const [whole, code, strong, label, name] = found;
    if (code) parts.push({ kind: 'code', text: code });
    else if (strong) parts.push({ kind: 'strong', text: strong });
    else if (Object.hasOwn(links, name)) parts.push({ kind: 'link', text: label, href: links[name] });
    else plain(whole);
    at = found.index + whole.length;
  }
  plain(text.slice(at));
  return parts;
}
