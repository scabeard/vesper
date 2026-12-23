#!/usr/bin/env bash
# ============================================================================
# Vesper ESP Examples - assemble and run every example program on the real VM
#
# Usage:
#   ./run_all.sh            # assemble + run all examples
#   ./run_all.sh --listing  # also print the byte-level assembly listings
# ============================================================================
set -u

cd "$(dirname "$0")"
ASM="../vesper-gui/src/core/assembler.py"
VM="../vesper-esp/build/vesper-esp-modular"
BUILD="build"
LISTING=""
[ "${1:-}" = "--listing" ] && LISTING="--listing"

if [ ! -x "$VM" ]; then
    echo "VM runtime not built - run 'make' in ../vesper-esp first" >&2
    exit 1
fi

mkdir -p "$BUILD"
failures=0

for src in *.vsp; do
    name="${src%.vsp}"
    bin="$BUILD/$name.vspbin"
    echo "=================================================================="
    echo "=== $src"
    echo "=================================================================="
    if ! python3 "$ASM" "$src" -o "$bin" $LISTING; then
        echo "!!! ASSEMBLY FAILED: $src"
        failures=$((failures + 1))
        continue
    fi
    timeout 15 "$VM" "$bin" 2>&1 | grep -v 'Analysis environment'
    if [ "${PIPESTATUS[0]}" != "0" ]; then
        echo "!!! RUN FAILED: $src"
        failures=$((failures + 1))
    fi
    echo
done

echo "=================================================================="
if [ "$failures" -eq 0 ]; then
    echo "All examples assembled and ran successfully."
else
    echo "$failures example(s) FAILED."
fi
exit "$failures"
