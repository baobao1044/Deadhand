#!/usr/bin/env bash
# Run a command with the Rust and WinLibs toolchains on PATH.
# Usage: scripts/with-toolchain.sh cargo test --workspace
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

# WinLibs is installed by winget under a versioned package directory.
WINLIBS_BIN="$(ls -d "$LOCALAPPDATA"/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT.LLVM_*/mingw64/bin 2>/dev/null | head -n 1 || true)"
if [ -z "$WINLIBS_BIN" ]; then
    echo "warning: WinLibs MinGW bin directory not found; C linking may fail" >&2
else
    export PATH="$WINLIBS_BIN:$PATH"
fi

exec "$@"
