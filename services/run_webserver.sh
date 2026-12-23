#!/usr/bin/env bash
# ============================================================================
# Vesper In-Memory Web Server - assemble + launch on the real VM
#
# Usage:
#   ./run_webserver.sh          # serve on 0.0.0.0:8080
#   ./run_webserver.sh 9090     # serve on 0.0.0.0:9090
#
# The served page exists ONLY in the Vesper VM's 64KB memory while this
# runs - kill the server (Ctrl+C) and the site is gone without a trace.
# ============================================================================
set -u

cd "$(dirname "$0")"
ASM="../vesper-gui/src/core/assembler.py"
VM="../vesper-esp/build/vesper-esp-modular"
BUILD="build"
SRC="01_in_memory_webserver.vsp"
PORT="${1:-8080}"

if [ ! -x "$VM" ]; then
    echo "VM runtime not built - run 'make' in ../vesper-esp first" >&2
    exit 1
fi

mkdir -p "$BUILD"

# The port lives inside the program itself (socket_bind v5, N), so a
# non-default port is substituted into a build copy of the source.
RUNSRC="$BUILD/webserver_$PORT.vsp"
sed "s/socket_bind v5, 8080/socket_bind v5, $PORT/" "$SRC" > "$RUNSRC"
if ! grep -q "socket_bind v5, $PORT" "$RUNSRC"; then
    echo "!!! could not set port $PORT in $SRC" >&2
    exit 1
fi

BIN="$BUILD/webserver_$PORT.vspbin"
echo "=== assembling $RUNSRC"
python3 "$ASM" "$RUNSRC" -o "$BIN" || exit 1

echo
echo "=================================================================="
echo "  Vesper In-Memory Web Server"
echo "  The page exists ONLY in the VM's 64KB memory while this runs."
echo
echo "  Browse to:  http://127.0.0.1:$PORT/          (this machine)"
ip -4 -o addr show scope global 2>/dev/null | awk -v p="$PORT" '{split($4,a,"/"); print "              http://" a[1] ":" p "/          (lab network)"}'
echo
echo "  Ctrl+C to stop."
echo "=================================================================="
echo

exec "$VM" "$BIN"
