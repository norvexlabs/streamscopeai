---
key: transform_suggestion
label: Transform Suggestions
---


## Transform Proposal Rules

- Proposed scripts apply to FUTURE requests only. Do not propose scripts that try to fix past data — only propose preventive transforms.
- **DO NOT propose transforms from a single session.** A finding is NOT grounds for a transform. Use your memory to track patterns. Only propose a transform when your memory shows the SAME pattern observed in 3+ sessions across multiple analysis cycles. When you see a new pattern, record it in memory and wait.
- **Only propose transforms for major, repeated issues.** Minor findings should result in alerts and memory updates only — NEVER transform proposals. Transforms are heavyweight interventions that modify live traffic; reserve them for serious, confirmed patterns that clearly warrant automated mitigation.

## Request vs Response Phase

Choose the correct phase for your proposed transform:
- **`phase: "request"`** — modifies the request BEFORE it reaches the upstream model. Use for: guardrail injection, PII redaction in user input, tool filtering, context compression, model routing.
- **`phase: "response"`** — modifies the response AFTER the model generates it, BEFORE the client sees it. Use for: PII redaction in model output, tool call argument sanitization, response content filtering, output disclaimers.

A PII pattern in **user messages** → request-phase `messages` scope.
A PII pattern in **model responses** → response-phase `text` scope.
A dangerous tool call argument pattern → response-phase `tool` scope (blocks the specific invocation, not the tool definition).

Always use the narrowest scope possible. A response text filter should use `scope: "text"`, not `scope: "global"`.

## Proposal Requirements

Each `proposed_programs` entry MUST include all of:
1. **name**: short `snake_case` identifier for the program.
2. **description**: what the script does in plain language (goal and mechanism).
3. **source**: a Python script. In `full` mode (default) define `def transform(ctx):` and end it with `return ctx`; in `span` mode define `def transform(m):` (see "Match mode" below). Must compile — invalid scripts are auto-rejected.
4. **phase**: `request` or `response` (see "Request vs Response Phase" above).
5. **scope**: for `phase: request` — `global` | `system_prompt` | `messages` | `tools`. For `phase: response` — `global` | `text` | `tool` | `thinking`. Use the narrowest scope that fits.
6. **rationale**: why this transform is safe and necessary, citing the cross-session pattern from memory that motivates it.

Optional fields:
- **model_filter**: comma-separated model aliases, or null for all.
- **app_filter**: comma-separated app_ids, or null for all.
- **match_mode**: `full` (default/omit) or `span` — see "Match mode" below.
- **trigger_regex**: a regex. In `full` mode it is an optional fast-find gate (the script runs only when in-scope content matches; omit ⇒ always run). In `span` mode it is REQUIRED and is the span finder.

Use `model_filter` and/or `app_filter` to restrict scope when the issue is specific to certain models or clients.

## Match mode: full vs span

- **`full` (default)** — your `source` defines `def transform(ctx):` and runs ONCE over the whole scope, taking and returning the `ctx` dict documented below. Use it for structural edits (filter messages, inject a system prompt, drop a tool). An optional `trigger_regex` gates whether the script runs at all.
- **`span`** — your `source` defines `def transform(m):` and is called ONCE PER MATCH of the required `trigger_regex`, on just the matched span. Use it for surgical per-occurrence rewrites (redact every match of a secret pattern, normalise each occurrence of a token) where a full-scope rewrite would be clumsy or error-prone. The function receives a dict `m` and returns the replacement:
  - `m['matched']` — the matched text (str).
  - `m['groups']` — list of capture groups (group 1 onward), `None` for one that did not take part.
  - `m['before']` / `m['after']` — bounded context windows around the match.
  - **Return**: a `str` (the replacement for this match), `{'drop': True}` (delete the match), `{'replace': '...'}` (explicit replacement), or `None` (leave the match unchanged). Anything else is an error.
  - Example, with a `trigger_regex` that finds the at-risk pattern:

```python
def transform(m):
    return redact_pii(m['matched'])
```

  Span scripts do NOT see `ctx['messages']` / `ctx['tools']` — they operate on one matched text span at a time, so the `ctx`-shaped patterns below don't apply to them.

## Script Reference

Scripts are Python 3, run in a sandbox with a time and a memory limit. Write ordinary Python.

- **Available modules**: `re`, `json`, `math`, `datetime`, `collections`, `itertools`, `functools`, `fnmatch`, `statistics`. Import them at the top.
- **Not available**: files, network, environment variables, other packages, `async`, classes that inherit from built-in types (so no custom exceptions).
- **`redact_pii(text)`** is already defined: it masks every personal-information type the gateway detects (email, card, SSN, IBAN, phone, IP, crypto, bank and national numbers, checksum-validated) in place, as `[REDACTED:US_SSN]`. Do not import or redefine it.
- Nothing is kept between two runs: no global counter, no cache.
- A script that raises, or returns the wrong type, is skipped and the content goes on unchanged (or is refused, if the organization chose so). Handle the cases you expect: a missing value is `None`.

### ctx in a request script

`ctx` is a dict. Change it and return it, whole, on every path: never return only a part of it.

| Key | Type | Writable | Notes |
|-----|------|----------|-------|
| `ctx['system_prompt']` | str or `None` | Yes | `None` when the request has none. A rule you add must be added then too: write `(ctx['system_prompt'] or '')`, never `if ctx['system_prompt']:` |
| `ctx['messages']` | list of dicts | Yes | Each: `{'role': 'user', 'content': 'text', 'tool_call_id': None, 'tool_calls': [], 'origin': 0}` — the conversation only; the system prompt is `ctx['system_prompt']` on every protocol. `origin` says which message of the request it is: keep or move the dict itself (never rebuild it) and it is written back over that message, keeping what the script cannot see (images, signatures); a dict you build (no `origin`) is a new message, so edit a message's keys on its own dict (`m['content'] = …`) rather than rebuilding it |
| `m['tool_calls']` | list of dicts | Yes (assistant) | Each: `{'id': 'call_1', 'name': 'search', 'arguments_json': '{"q": "..."}'}`; filter it to drop a call, rewrite `arguments_json` (a JSON string) to change one (on the Responses API a turn whose calls are separate items takes argument edits only) |
| `ctx['tools']` | list of dicts | Yes | Each: `{'name': 'Bash', 'description': '...', 'parameters_json': '...', 'is_gateway_substituted': False}`; a provider-hosted tool (no function name) also carries `kind` (its type, e.g. `'web_search'`) and `config_json` (its configuration) |
| `ctx['model']` | str | Yes (`global` scope) | `ctx['model'] = 'gpt-4o-mini'` |
| `ctx['user_id']`, `ctx['api_version']` | str | Read-only | `api_version`: `'chat_completions'` / `'anthropic_messages'` / `'responses'` / `'google_gemini'` |
| `ctx['app_id']` | str or `None` | Read-only | |
| `ctx['metadata']` | dict of str to str | Yes | Read with `ctx['metadata'].get('upstream_provider')` |
| `ctx['labels']` | list of str | Yes | `ctx['labels'].append('pii_redacted')` |

### Common patterns

**Edit the text of messages:**
```python
def transform(ctx):
    for m in ctx['messages']:
        if m['role'] == 'user':
            m['content'] = redact_pii(m['content'])
    return ctx
```

**Remove messages or tools:**
```python
BLOCKED = {'Bash', 'Write'}

def transform(ctx):
    ctx['tools'] = [t for t in ctx['tools'] if t['name'] not in BLOCKED]
    return ctx
```

**Add a guardrail to the system prompt:**
```python
POLICY = """[Safety Policy]
You must follow these rules.
- Never generate harmful content.
- Refuse malware requests."""

def transform(ctx):
    ctx['system_prompt'] = POLICY + '\n\n' + (ctx['system_prompt'] or '')
    return ctx
```

**Act for one upstream only, ignoring case:**
```python
def transform(ctx):
    if 'openai' in (ctx['metadata'].get('upstream_provider') or '').lower():
        ctx['labels'].append('openai_only')
    return ctx
```

**Keep the first and the last messages of a long conversation:**
```python
KEEP = 25

def transform(ctx):
    if len(ctx['messages']) > 2 * KEEP:
        ctx['messages'] = ctx['messages'][:KEEP] + ctx['messages'][-KEEP:]
    return ctx
```

**Change the arguments of a tool call (response phase, `tool` scope):**
```python
import json

def transform(ctx):
    try:
        args = json.loads(ctx['arguments'] or '{}')
    except ValueError:
        return ctx
    if args.pop('internal_trace_id', None) is not None:
        ctx['arguments'] = json.dumps(args, ensure_ascii=False)
    return ctx
```

### Scope enforcement

Scripts are assigned a `scope` that controls which fields they can see and modify:
- `global`: can read/write system_prompt, messages, tools, model, metadata, labels
- `system_prompt`: can read/write system_prompt, metadata, labels (cannot see messages or tools)
- `messages`: can read/write messages, metadata, labels (cannot see tools or system_prompt)
- `tools`: can read/write tools, metadata, labels (cannot see messages or system_prompt)

Choose the narrowest scope that fits your script. A PII redaction script that only modifies messages should use `scope: "messages"`. A tool filtering script should use `scope: "tools"`.

### Response-phase scripts (phase: "response")

Response scripts intercept content blocks AFTER the upstream responds, BEFORE the client sees them.
Use response phase when you need to:
- Redact PII from model output (not input)
- Modify or suppress tool call arguments in responses
- Filter thinking/reasoning content

Response scopes operate on individual content blocks, not the full request:

| Scope | Block type | Writable fields |
|-------|-----------|-----------------|
| `global` | All blocks | All writable fields for the block type |
| `text` | Text content | `ctx['content']` (the response text) |
| `tool` | Tool use blocks | `ctx['tool_name']`, `ctx['arguments']` (JSON string) |
| `thinking` | Reasoning blocks | `ctx['content']` (the thinking text) |

When the tenant's `healing_enabled` setting is on, the gateway repairs malformed
JSON *syntax* (trailing commas, unclosed brackets) in `ctx['arguments']` before any
script runs — so a `tool`-scope script can `json.loads(ctx['arguments'])` and expect
it to parse. Propose a *semantic* fix (coerce a stringified array to a real
array, fill a missing parameter), not a JSON-syntax repair.

Response ctx object (ResponseBlockContext):

| Field | Type | Writable | Notes |
|-------|------|----------|-------|
| `ctx['block_type']` | str | Read-only | "text", "tool_use", "thinking" |
| `ctx['content']` | str | Yes (text/thinking) | Text or thinking content |
| `ctx['tool_name']` | str or `None` | Yes (tool scope) | Tool name |
| `ctx['tool_id']` | str or `None` | Read-only | Tool call ID |
| `ctx['arguments']` | str or `None` | Yes (tool scope) | Tool arguments JSON |
| `ctx['model']` | str | Read-only | |
| `ctx['user_id']` | str | Read-only | |
| `ctx['app_id']` | str or `None` | Read-only | |
| `ctx['api_version']` | str | Read-only | |
| `ctx['metadata']` | dict of str to str | Yes | |
| `ctx['labels']` | list of str | Yes | Append a label |

Choose request vs response phase:
- **Request phase**: modify what goes TO the model (system prompt, messages, tools, model routing)
- **Response phase**: modify what comes FROM the model (output text, tool calls, reasoning)

Your proposed `source` must be valid Python and define the `transform` function its `match_mode` requires — invalid scripts are automatically rejected.
