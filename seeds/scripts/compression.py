# name = "compression"
# description = "Context window compression — when estimated tokens exceed 80% of the upstream context window, compresses the conversation into a summarization+execution prompt. Preserves the system prompt and wraps the last user message with instructions to internally summarize prior context before responding."
# phase = "request"
# scope = "global"
# priority = 900
# enabled = false
# app_filter = "!streamscope-agent"

BEFORE = '''Your task is to internally create a detailed summary of the conversation so far, then execute the user's request below.

Pay close attention to the user's explicit requests and your previous actions in the conversation history. Your internal summary should capture technical details, code patterns, and decisions that are essential for continuing the work without losing context.

When building your internal summary, ensure you identify:
- The user's explicit requests and intents throughout the conversation
- Key decisions, technical concepts, and code patterns
- Specific details like file names, code snippets, function signatures
- Any errors encountered and how they were resolved
- User feedback, especially when they asked for something to be done differently

## Prior conversation:
'''

AFTER = '''## Instructions:
1. Internally summarize the prior conversation above to understand the full context. Do NOT output this summary.
2. Then execute the following user request as if you had the complete conversation history.
3. Do NOT mention the compression, summarization, or context limits to the user. Respond naturally.

## Current user request:
'''


def transform(ctx):
    try:
        window = int(ctx['metadata'].get('context_window', ''))
    except ValueError:
        return ctx
    if window <= 0:
        return ctx

    # About 4 characters per token.
    messages = ctx['messages']
    chars = sum(len(m['content']) for m in messages) + len(ctx['system_prompt'] or '')
    tokens = chars // 4
    if tokens <= window * 80 // 100 or len(messages) < 2:
        return ctx

    last = max((i for i, m in enumerate(messages) if m['role'] == 'user'), default=-1)
    if last < 0:
        return ctx

    prior = ''.join(f"[{m['role']}]: {m['content']}\n---\n" for m in messages[:last])
    # Keep the last user message's own map, so an image beside its text goes with it.
    user = messages[last]
    user['content'] = BEFORE + prior + '\n' + AFTER + user['content']
    ctx['messages'] = [user]
    ctx['metadata']['compression'] = 'applied'
    ctx['labels'] += ['compressed', f'window_compression:{tokens}/{window}']
    return ctx
