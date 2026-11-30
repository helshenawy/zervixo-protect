#!/usr/bin/env bash
# Builds zx_loader.so on Linux. Needs php-dev (gives php-config) and gcc.
#   Ubuntu/Debian: sudo apt install -y php-cli php-dev build-essential
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ ! -f "$ROOT/zx_key.h" ]; then
    echo "zx_key.h missing: run \"php generate_key.php $ROOT\" first." >&2
    exit 1
fi

command -v php-config >/dev/null || { echo "php-config not found (install php-dev)." >&2; exit 1; }
command -v gcc >/dev/null || { echo "gcc not found (install build-essential)." >&2; exit 1; }

INCLUDE_DIR="$(php-config --include-dir)"

gcc -shared -fPIC -O2 -Wall \
    -I"$INCLUDE_DIR" -I"$INCLUDE_DIR/main" -I"$INCLUDE_DIR/Zend" -I"$INCLUDE_DIR/TSRM" \
    "$ROOT/zx_loader.c" \
    -o "$ROOT/zx_loader.so"

echo "Built: $ROOT/zx_loader.so"
