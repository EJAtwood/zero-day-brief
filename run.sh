#!/usr/bin/env sh
cd "$(dirname "$0")"
(sleep 2; (xdg-open http://localhost:8787 || open http://localhost:8787) >/dev/null 2>&1) &
exec python3 serve.py "$@"
