# name = "email_anonymizer_response"
# description = "Tutorial: anonymizes email addresses in LLM response text. Replaces any email (e.g. john@company.com) with anonymous@anonymous.org before the client receives it. Disabled by default — enable to activate."
# phase = "response"
# scope = "text"
# priority = 100
# enabled = false
# app_filter = "!streamscope-agent"
# trigger_regex = "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
# match_mode = "span"

# A span script: the gateway finds every match of `trigger_regex` in the text and asks
# transform(m) about each one. Matches are asked about together, a bounded number in each run.
#
#   m['matched']  the matched text, e.g. "john@company.com"
#   m['groups']   the capture groups, [] when the pattern has none
#   m['before']   a little of the text just before the match
#   m['after']    a little of the text just after it
#
# Return a string to replace the match, {'drop': True} to remove it, or None to leave it.
def transform(m):
    return 'anonymous@anonymous.org'
