#!/bin/sh
# Each refusal of the template, planned through this directory's root: the plan must fail, naming
# the variable's rule. A positive control plans first, so a refusal is never a broken harness.
set -eu
cd "$(dirname "$0")"
export TF_IN_AUTOMATION=1
base='-var=setup_admin_email=ops@example.com -var=domains={console="admin.example.com"}'

plan() { tofu plan -input=false -refresh=false -lock=false $base "$@" 2>&1; }

out=$(plan -var=tls=internal) || { echo "FAIL positive control: the minimum does not plan:" >&2; printf '%s\n' "$out" >&2; exit 1; }

fails=0
refused() { # <expected text> <tofu args…>
  want=$1; shift
  if out=$(plan "$@"); then
    echo "FAIL planned: $*" >&2; fails=$((fails + 1))
  elif ! printf '%s' "$out" | grep -qF "$want"; then
    echo "FAIL $*: refused without \"$want\":" >&2; printf '%s\n' "$out" >&2; fails=$((fails + 1))
  else
    echo "ok   refused: $*"
  fi
}

refused "cloudflare_api_token: required with tls = dns-cloudflare" -var=tls=dns-cloudflare
refused "cloudflare_api_token: required with tls = dns-cloudflare" -var=tls=internal -var=cloudflare_api_token=x
refused "cloudflare_api_token: required with tls = dns-cloudflare" -var=tls=dns-cloudflare -var=cloudflare_api_token=
refused "cloudflare_api_token: required with tls = dns-cloudflare" -var=tls=dns-cloudflare '-var=cloudflare_api_token=  '
refused "tls: acme, dns-cloudflare or internal" -var=tls=byo
refused "acme_email: only with tls = acme or dns-cloudflare" -var=tls=internal -var=acme_email=a@example.com
refused "metrics_allow: each a CIDR" -var=tls=internal '-var=metrics_allow=["not-a-cidr"]'
refused "inputs: SETUP_ADMIN_EMAIL" -var=tls=internal '-var=inputs={SETUP_ADMIN_EMAIL="x@example.com"}'
refused "inputs: the routes' names are given by domains" -var=tls=internal '-var=inputs={ADMIN_DOMAIN="b.example.com"}'
refused "inputs: the routes' names are given by domains" -var=tls=internal '-var=inputs={STOWAGE_CLOUDFLARE_API_TOKEN="x"}'
refused "setup_admin_email: an email address" -var=tls=internal -var=setup_admin_email=nobody
refused "domains: route → name" -var=tls=internal '-var=domains={console=""}'

[ "$fails" -eq 0 ] || exit 1
