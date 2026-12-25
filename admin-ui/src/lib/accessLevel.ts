import type { components } from './generated/api-types';

export type AccessLevel = components['schemas']['AccessLevel'];
export type WorkspaceAccessLevel = components['schemas']['WorkspaceAccessLevel'];
type Line = components['schemas']['AccessLine'];
type LineKind = components['schemas']['AccessLineKind'];
type Value = components['schemas']['AccessValue'];

export const LEVELS: { value: AccessLevel; label: string; explained: string }[] = [
  { value: 'by_user', label: 'By the user', explained: 'Developers choose what they use. You are not asked.' },
  { value: 'balanced', label: 'Balanced', explained: 'Developers choose, you see what they chose, and they ask you for the rest.' },
  { value: 'by_request', label: 'By request', explained: 'Developers use what you approved, and ask you for anything else.' },
];

export function levelLabel(level: AccessLevel): string {
  return LEVELS.find((l) => l.value === level)?.label ?? level;
}

export const LINE_LABELS: Record<LineKind, string> = {
  skills: 'Skills',
  local_mcp: 'Local MCP servers',
  network_profiles: 'Network profiles',
  models: 'LLM providers',
  mcp_servers: 'Remote MCP servers',
  clients: 'AI clients',
  personal_keys: 'Personal API keys',
};

const VALUE_LABELS: Record<Value, string> = {
  open: 'Anything that is not blocked',
  guided: 'What you approved, or what the developer trusts',
  locked: 'Only what you approved',
  own: 'Developers make their own',
  own_shown: 'Developers make their own, and you see them',
  shared_only: 'Only the ones you offer',
  everything: 'All the organisation offers',
  granted: 'What is granted',
  allowed: 'Developers make their own',
  refused: 'None: only ssai gets keys',
};

/** What a line is set to, in words, with how much it leaves out. */
export function valueLabel(line: Pick<Line, 'value' | 'not_granted' | 'none_offered'>): string {
  if (line.none_offered) return 'None is set up yet';
  const label = VALUE_LABELS[line.value];
  return line.not_granted > 0 ? `${label}: ${line.not_granted} not granted` : label;
}

/** The lines choosing `level` writes, with what each becomes. A grant is only ever added. */
export function changesTo(level: AccessLevel, lines: Line[]): { line: LineKind; from: string; to: string }[] {
  return lines
    .filter((l) => l.value !== l.targets[level] && l.targets[level] !== 'granted')
    .map((l) => ({ line: l.line, from: valueLabel(l), to: VALUE_LABELS[l.targets[level]] }));
}
