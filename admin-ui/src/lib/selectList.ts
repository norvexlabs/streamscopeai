// The rows of `<SelectInput>`'s drawn list: how they group, and what a screen
// reader is told as the keys move over them.

export type SelectOption = {
  kind: 'option';
  /** Its index in the native select, groups not counted. */
  index: number;
  label: string;
  disabled: boolean;
  title: string;
  /** The label of its `<optgroup>`; empty outside one. */
  group: string;
};
export type SelectRow = { kind: 'group'; label: string } | SelectOption;

export type SelectSection = { group: string; options: SelectOption[] };

/** The rows in order, one section per `<optgroup>` and per run of options outside one. */
export function sectionsOf(rows: readonly SelectRow[]): SelectSection[] {
  const out: SelectSection[] = [];
  for (const row of rows) {
    if (row.kind === 'group') {
      out.push({ group: row.label, options: [] });
      continue;
    }
    const last = out.at(-1);
    if (last && last.group === row.group) last.options.push(row);
    else out.push({ group: row.group, options: [row] });
  }
  return out;
}

export type SpokenWords = {
  position: (position: number, count: number) => string;
  selected: string;
};

/**
 * The option at `active`, as a native list has it read: its group when the
 * keys come from another one (`from`, -1 as the list opens), its label, whether
 * it is the selected one, and its place among all the options. Empty when no
 * option can be chosen.
 */
export function optionSpoken(
  rows: readonly SelectRow[],
  active: number,
  from: number,
  selected: number,
  words: SpokenWords
): string {
  const options = rows.filter((r) => r.kind === 'option');
  const at = options.findIndex((o) => o.index === active);
  if (at < 0) return '';
  const option = options[at];
  const left = options.find((o) => o.index === from)?.group ?? '';
  return [
    option.group !== left ? option.group : '',
    option.label.trim(),
    active === selected ? words.selected : '',
    words.position(at + 1, options.length)
  ]
    .filter(Boolean)
    .join(', ');
}
