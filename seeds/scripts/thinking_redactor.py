# name = "thinking_redactor"
# description = "Redacts thinking/reasoning blocks from LLM responses before the client receives them. Prevents exposure of internal chain-of-thought which may contain PII, business logic, or sensitive reasoning traces ('leaky thoughts'). Replaces content with a placeholder. Disabled by default."
# phase = "response"
# scope = "thinking"
# priority = 50
# enabled = false
# app_filter = "!streamscope-agent"

def transform(ctx):
    # The block itself is kept, so a client that expects thinking still gets one.
    ctx['content'] = '[internal reasoning redacted by policy]'
    ctx['labels'].append('thinking_redacted')
    return ctx
