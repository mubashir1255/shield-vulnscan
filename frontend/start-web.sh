#!/bin/sh
set -eu

: "${APP_USER:?Set APP_USER in .env}"
: "${APP_PASSWORD_HASH:?Set APP_PASSWORD_HASH in .env}"

if ! printf '%s\n' "$APP_PASSWORD_HASH" | grep -Eq '^\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$'; then
    echo "Set APP_PASSWORD_HASH to a single-quoted bcrypt hash in .env." >&2
    exit 1
fi

# Compare the password itself so a fresh bcrypt salt cannot hide the demo login.
password_file=$(mktemp)
trap 'rm -f "$password_file"' EXIT
printf 'dashboard:%s\n' "$APP_PASSWORD_HASH" > "$password_file"
if htpasswd -vb "$password_file" dashboard admin >/dev/null 2>&1; then
    echo "Replace the demo password admin with a custom dashboard password." >&2
    exit 1
else
    result=$?
    # htpasswd returns 3 for a password mismatch. Other errors prevent startup.
    if [ "$result" -ne 3 ]; then
        echo "Could not verify the dashboard password configuration." >&2
        exit 1
    fi
fi

rm -f "$password_file"
trap - EXIT
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
