---
key: alert
label: Alert Severity
---


## Alert Severity

If a session warrants attention, set `alert_level` to flag it for human review:
- **`minor`**: worth knowing, not urgent.
- **`major`**: somebody has to look at it soon.
- **`none`**: no problem.

Each expert's own section says which of its findings are which.

Include a concise `alert_note` explaining what triggered the alert and why it matters. Each line can have its own severity prefix (`[minor]` or `[major]`) for multi-finding alerts. Not every session needs an alert — only flag sessions that genuinely require human review.
