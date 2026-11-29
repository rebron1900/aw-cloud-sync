#!/usr/bin/env bash
# Build the aw-webui front end from upstream and install it where the r5 API
# serves it as `webui_dist`.  Verified 2026-11-29 with node v24.22.3 and
# aw-webui commit db9da79 (vue-cli build, ~62 s, dist 23 MB).
#
#   ./deploy/build-aw-webui.sh [--ref <branch-or-sha>] [--dest <dir>]
#
# Why a script: aw-webui ships no prebuilt dist for release, the build needs a
# modern node, and a deployment needs three things the repo checkout does not
# guarantee -- a clean shallow clone, the postinstall hooks npm 11 skips, and a
# logo.png (aw-server normally serves that file; this service only serves dist).
set -euo pipefail

REF=${REF:-master}
DEST=${DEST:-$HOME/awcs-webui/dist}
SRC=${SRC:-$HOME/build/aw-webui}
NODE_VER=${NODE_VER:-v24.22.3}
NODE_DIR=${NODE_DIR:-$HOME/opt/node-$NODE_VER-linux-x64}

if [ ! -x "$NODE_DIR/bin/node" ]; then
  mkdir -p "$HOME/opt"
  curl -sSL -o /tmp/node.tar.xz "https://nodejs.org/dist/$NODE_VER/node-$NODE_VER-linux-x64.tar.xz"
  tar -C "$HOME/opt" -xf /tmp/node.tar.xz
fi
export PATH="$NODE_DIR/bin:$PATH"

if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch "$REF" https://github.com/ActivityWatch/aw-webui.git "$SRC"
else
  git -C "$SRC" fetch --depth 1 origin "$REF"
  git -C "$SRC" checkout FETCH_HEAD
fi

cd "$SRC"
npm ci --no-audit --no-fund
npm run build

mkdir -p "$(dirname "$DEST")"
rm -rf "$DEST"
cp -r "$SRC/dist" "$DEST"
# aw-server serves this next to the UI; without it the header logo 404s.
if [ -f /mnt/d/developer/aw-webui/dist/logo.png ]; then
  cp /mnt/d/developer/aw-webui/dist/logo.png "$DEST/logo.png"
fi

{
  echo "source=https://github.com/ActivityWatch/aw-webui"
  echo "commit=$(git rev-parse HEAD)"
  echo "built=$(date -Iseconds)"
  echo "node=$($NODE_DIR/bin/node -v)"
} > "$(dirname "$DEST")/BUILD.txt"
cat "$(dirname "$DEST")/BUILD.txt"
du -sh "$DEST"
