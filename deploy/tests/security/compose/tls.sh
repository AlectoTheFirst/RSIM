#!/usr/bin/env bash
# Isolated Linux CI worker only. The fixture generates and discards all keys.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -B host_fixture.py
