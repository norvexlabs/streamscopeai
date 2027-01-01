#!/usr/bin/env bash
#
# encryption-key-check.sh — says whether a stored value still needs the previous
# ENCRYPTION_KEY. The installer runs it before the last step of a change of the key
# (`secrets rotate ENCRYPTION_KEY --finish`), on every deploy shape, and keeps the
# previous key unless it exits 0.
#
#   0  nothing needs the previous key
#   1  values are left under it
#   2  cannot tell: no answer, or a service that does not hold the previous key. It
#      would count what that key encrypted as unreadable, not as left
#
# What neither key reads does not hold the change: the previous key would not bring
# it back. The last line on stderr is shown to the operator. Nothing goes to stdout.
#
# Inputs:
#   ADMIN_API_URL            where to reach the API (default http://admin-api:9090)
#   INTERNAL_SERVICE_SECRET  what the services present to each other
set -uo pipefail

unknown() { printf 'cannot tell: %s\n' "$*" >&2; exit 2; }

[ -n "${INTERNAL_SERVICE_SECRET:-}" ] || unknown "INTERNAL_SERVICE_SECRET is not set"
# The secret goes in on stdin: an argument is readable in /proc by the host's accounts.
answer="$(printf 'Authorization: Bearer %s\n' "$INTERNAL_SERVICE_SECRET" \
  | curl -sS -f --max-time 300 -H @- "${ADMIN_API_URL:-http://admin-api:9090}/api/v1/internal/encryption-key" 2>/dev/null)" \
  || unknown "the admin service did not answer"
read -r step left < <(jq -r '"\(.step) \(.values.left)"' <<<"$answer" 2>/dev/null) || unknown "the answer of the admin service is not understood"
[ "$step" = swapped ] || unknown "the admin service does not hold the previous key"
case "$left" in
  0) exit 0 ;;
  ''|*[!0-9]*) unknown "the answer of the admin service is not understood" ;;
  *) printf 'stored values that still need the previous key: %s. They are encrypted again in the background: try again in a minute\n' "$left" >&2; exit 1 ;;
esac
