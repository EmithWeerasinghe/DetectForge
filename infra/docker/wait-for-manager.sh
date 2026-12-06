#!/bin/sh
# Wait for the Wazuh manager API to answer on loopback (PLAN.md §13.5 replay job).
# Used by CI once the manager service is up. Exits non-zero if it never becomes ready.
set -eu

URL="${1:-https://127.0.0.1:55000/}"
TRIES="${2:-60}"
SLEEP="${3:-5}"

i=0
while [ "$i" -lt "$TRIES" ]; do
    # -k: the lab manager uses a self-signed cert; we only check reachability here.
    if curl -ks --max-time 5 "$URL" >/dev/null 2>&1; then
        echo "manager API reachable at $URL"
        exit 0
    fi
    i=$((i + 1))
    echo "waiting for manager API ($i/$TRIES)..."
    sleep "$SLEEP"
done

echo "manager API did not become ready at $URL" >&2
exit 1
