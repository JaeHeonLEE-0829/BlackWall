#!/usr/bin/env bash
set -u

echo "=== BlackWall Linux Rust Bootstrap & Diagnostic ==="

if [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

if ! command -v rustc >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
  echo "[INFO] rustc/cargo not found. Attempting user-space rustup install (no sudo required)..."
  INSTALL_OK=0
  if command -v curl >/dev/null 2>&1; then
    if curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --component rustfmt,clippy; then
      INSTALL_OK=1
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget -qO- https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --component rustfmt,clippy; then
      INSTALL_OK=1
    fi
  else
    echo "[WARN] Neither curl nor wget is available."
  fi

  if [ -d "$HOME/.cargo/bin" ]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  fi

  if [ "$INSTALL_OK" -ne 1 ] || ! command -v cargo >/dev/null 2>&1; then
    echo "[FALLBACK] Unable to install Rust locally in this Linux environment (offline/restricted/no downloader)."
    echo "[ACTION] Do NOT stop development. Switch to Tier 2 Remote Windows CI verification:"
    echo "         1) Implement platform-abstracted Rust code"
    echo "         2) git commit && git push origin main (or feature branch)"
    echo "         3) Run 'gh run watch' to verify .github/workflows/windows-ci.yml (ubuntu + windows-latest)"
    exit 2
  fi
else
  echo "[OK] Rust toolchain already installed."
fi

if command -v rustup >/dev/null 2>&1; then
  echo "[INFO] Ensuring rustfmt, clippy, and Windows cross-check target..."
  rustup component add rustfmt clippy >/dev/null 2>&1 || true
  if ! rustup target add x86_64-pc-windows-msvc; then
    echo "[WARN] Failed to add x86_64-pc-windows-msvc target."
  fi
  if ! rustup target add x86_64-pc-windows-gnu; then
    echo "[WARN] Optional target x86_64-pc-windows-gnu not added (non-fatal)."
  fi
fi

echo "--- Diagnostic Summary ---"
rustc --version || true
cargo --version || true
if command -v rustup >/dev/null 2>&1; then
  rustup target list --installed || true
fi
if command -v gh >/dev/null 2>&1; then
  gh --version | head -n 1 || true
else
  echo "[INFO] gh CLI not found in PATH."
fi
echo "[DONE] Linux Rust bootstrap ready. Add 'export PATH=\"\$HOME/.cargo/bin:\$PATH\"' in subshells if needed."
