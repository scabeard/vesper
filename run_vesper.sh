#!/bin/sh
# Vesper ESP Malware Lab - one-command launcher
# Builds the VM runtime (if needed) and starts the GUI.
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== Vesper ESP Malware Lab ==="

# Check dependencies
python3 -c "import PyQt6" 2>/dev/null || {
    echo "[setup] Installing Python dependencies..."
    pip3 install -r "$DIR/vesper-gui/requirements.txt"
}

# Build the modular VM runtime if missing
if [ ! -f "$DIR/vesper-esp/build/vesper-esp-modular" ]; then
    echo "[setup] Building the Vesper ESP modular runtime..."
    make -C "$DIR/vesper-esp"
fi

# Build the C reference demo if missing
if [ ! -f "$DIR/vesper-esp/demo/virtual_esp_demo" ]; then
    echo "[setup] Building the C reference demo..."
    gcc -O2 -o "$DIR/vesper-esp/demo/virtual_esp_demo" \
        "$DIR/vesper-esp/demo/virtual_esp_demo.c"
fi

echo "[start] Launching Vesper ESP GUI..."
cd "$DIR/vesper-gui/src"
exec python3 main.py "$@"
