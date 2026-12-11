#!/bin/sh
# Launch freeq-agy's bundled MCP server (`dist/server.js`), locating `node`
# on PATH with fallbacks for mise, nvm, and Homebrew.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root="${PLUGIN_ROOT:-$here}"
node_bin=$(command -v node 2>/dev/null || true)
if [ -z "$node_bin" ] && [ -x "${HOME:-}/.local/share/mise/shims/node" ]; then
  node_bin="${HOME}/.local/share/mise/shims/node"
fi
if [ -z "$node_bin" ] && [ -x "${HOME:-}/.local/share/mise/installs/node/lts/bin/node" ]; then
  node_bin="${HOME}/.local/share/mise/installs/node/lts/bin/node"
fi
if [ -z "$node_bin" ]; then
  for p in "${HOME:-}"/.local/share/mise/installs/node/*/bin/node; do
    if [ -x "$p" ]; then
      node_bin="$p"
      break
    fi
  done
fi
if [ -z "$node_bin" ] && [ -s "${HOME:-}/.nvm/nvm.sh" ]; then
  . "${HOME}/.nvm/nvm.sh" >/dev/null 2>&1 || true
  node_bin=$(command -v node 2>/dev/null || true)
fi
if [ -z "$node_bin" ]; then
  for p in /opt/homebrew/bin/node /usr/local/bin/node /usr/bin/node; do
    if [ -x "$p" ]; then
      node_bin="$p"
      break
    fi
  done
fi
exec "${node_bin:-node}" "$root/dist/server.js"
