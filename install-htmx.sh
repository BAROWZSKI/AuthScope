#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
curl --fail --location --show-error --silent --max-time 30 'https://unpkg.com/htmx.org@2.0.7/dist/htmx.min.js' -o authscope/static/vendor/htmx.min.js
printf 'Local HTMX installed: %s bytes\n' "$(wc -c < authscope/static/vendor/htmx.min.js)"
