# name = "server_tool_filter"
# description = "Filters server-defined tools that the upstream does not support — drops any tool whose parameter schema is absent or is not a valid JSON object (the shape of an Anthropic-style server-defined tool such as web_search or code_execution). Tools the gateway's tool-policy substitution path has rewritten into proper function-tools (marked is_gateway_substituted) pass through unchanged. Only active when the upstream is not Anthropic."
# phase = "request"
# scope = "tools"
# priority = 50
# enabled = true
# app_filter = "claude-code"

import json


def is_function_tool(tool):
    """A genuine function-tool exposes a JSON-object parameter schema."""
    # The gateway's tool-policy substitution rewrote this one into a proper function-tool.
    if tool['is_gateway_substituted']:
        return True
    # A missing schema, or one that is not a JSON object, is the shape of a server-defined
    # tool (web_search, code_execution, ...) with no equivalent on a non-Anthropic backend.
    if tool['parameters_json'] is None:
        return False
    try:
        return isinstance(json.loads(tool['parameters_json']), dict)
    except ValueError:
        return False


def transform(ctx):
    # Server tools are native when the upstream is Anthropic.
    provider = ctx['metadata'].get('upstream_provider')
    if provider is None or 'anthropic' in provider.lower():
        return ctx
    kept = [tool for tool in ctx['tools'] if is_function_tool(tool)]
    if len(kept) < len(ctx['tools']):
        ctx['tools'] = kept
        ctx['labels'].append('tools_filtered')
    return ctx
