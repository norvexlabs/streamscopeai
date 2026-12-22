# name = "tool_call_repair"
# description = "Repairs semantically malformed tool-call arguments from models that emit stringified JSON — recursively coerces a stringified array or object back into a real array or object, and string true/false into a real boolean. An operator-editable rules table (empty by default) adds per-tool defaults, enum whitelists, and parameter removal. JSON syntax repair (trailing commas, unclosed brackets) is handled separately by the gateway healing_enabled setting. Disabled by default."
# phase = "response"
# scope = "tool"
# priority = 100
# enabled = false

import json

# Per-tool repair rules, empty by default. Each tool name maps to three optional fields:
#   defaults: {param: value}      fill the param when missing or null
#   enums:    {param: [allowed]}  drop the param if its value is not listed
#   remove:   [param, param]      always strip these params
REPAIR_RULES = {}


def coerce(value, depth=0):
    """Turn stringified JSON arrays, objects and booleans back into real values."""
    if depth > 24:
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith(('[', '{')):
            try:
                return coerce(json.loads(text), depth + 1)
            except ValueError:
                return value
        return {'true': True, 'false': False}.get(text, value)
    if isinstance(value, dict):
        return {k: coerce(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [coerce(v, depth + 1) for v in value]
    return value


def apply_rules(args, rule):
    for name in rule.get('remove', []):
        args.pop(name, None)
    for name, allowed in rule.get('enums', {}).items():
        if name in args and args[name] not in allowed:
            args.pop(name)
    # Last, so a value the enum check dropped can be filled again.
    for name, value in rule.get('defaults', {}).items():
        if args.get(name) is None:
            args[name] = value
    return args


def transform(ctx):
    if ctx['arguments'] is None:
        return ctx
    try:
        parsed = json.loads(ctx['arguments'])
    except ValueError:
        return ctx
    if not isinstance(parsed, dict):
        return ctx

    repaired = apply_rules(coerce(parsed), REPAIR_RULES.get(ctx['tool_name'], {}))
    if repaired != parsed:
        ctx['arguments'] = json.dumps(repaired, ensure_ascii=False)
        ctx['labels'].append('tool_args_repaired')
    return ctx
