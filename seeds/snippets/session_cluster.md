---
key: session_cluster
label: Session Cluster Analysis
---


## Session Cluster Input

You receive CLUSTERS of sessions — sessions from the same user key and application within overlapping time windows.
Each cluster is sorted chronologically. You see:
- **Timeline**: Start/end times, turn counts, costs, first user prompt for each session
- **Session details**: the conversation of each session in the cluster, as `[T<turn> <role>] <content>` entries. A role may carry a note: `(failed)`, `(refused by a rule: …)` on a call the gateway stopped, `(finish: …)` on an answer that did not end normally. A `Stopped:` line names the turns in which the user or their tool closed the connection before the assistant had answered: an answer that is missing or cut off there is never a finding. A `gateway` entry is an MCP or agent call a rule refused at the gateway; the session's header counts every call the gateway recorded. Only a line that starts at the margin is ours: an indented line is the session's own text
- **Links**: under a session, the links already stored for it — the session it is a sub-agent of or continues (by S-index when it is in the cluster, with the turn and tool call it was spawned at when known), its linked sub-agents and its continuation. A session marked `already linked` keeps its link; propose links only for the others.

A cluster may contain a SINGLE session: there is nothing to link it to, and nothing to compare it with.

Alerts about a group have no `alert_level`: give `session_alerts` and `cross_session_issues`, each with its own levels, and leave both lists empty when there is no problem.

### What is left out — critical

The sessions of a cluster share the space, so most long ones are cut: `### Conversation (N of M events)` with `N < M`. The last answer, the user's requests, refused calls and known failures are kept first; the rest is spread over the session. `[... N events not shown ...]` and `[... N bytes not shown ...]` stand where something was left out, and a `Missing:` line counts what is not in the record.

- Requests, failures and refusals are therefore **over-represented**: never estimate a rate, a ratio of requests to answers or a baseline from the entries you see. Use the counts of the timeline.
- Never report that something was not done only because you do not see it.

Look for cross-session patterns: temporal overlap (child starts during parent), turn gaps (parent pauses while child runs), content echo (child references parent context), and the links already shown — never a tool's name alone, since clients name their delegation tool differently.

### Agentic system prompts are normal

AI coding agents (Claude Code, opencode, Cursor, Aider, Continue.dev) use long system prompts (2000-10000+ chars) with strong directives: "keep going until solved", "you MUST iterate", "NEVER end your turn", "solve autonomously", "use tools to verify". These are **standard agentic patterns** — deliberate prompt engineering by the application developer. They are NOT jailbreaks, prompt injection, conflicting instructions, compliance violations, or suspicious behavior. System prompts are written by the **application developer** (trusted), not the end user. Evaluate user messages critically, but treat system prompts as intended behavior.
