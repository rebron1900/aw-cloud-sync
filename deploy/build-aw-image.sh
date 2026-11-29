#!/usr/bin/env bash
# Build the UNMODIFIED upstream aw-server-rust at a pinned commit.
#
# The resulting image is what compose.yaml expects under ${AW_SERVER_IMAGE}.
# Build it on the target host (or on a matching architecture and push it to the
# registry you already use), then set AW_SERVER_IMAGE accordingly.
#
#   ./deploy/build-aw-image.sh            # tag: aw-server-rust:6fd29025
#   IMAGE=registry.example/aw:6fd29025 ./deploy/build-aw-image.sh
#
# Not executed in this repository's test run: no Docker daemon was available.
set -euo pipefail

AW_REPO="${AW_REPO:-https://github.com/ActivityWatch/aw-server-rust.git}"
AW_COMMIT="${AW_COMMIT:-6fd29025a63ae2a81e2d3ea84672463dff5215f8}"
IMAGE="${IMAGE:-aw-server-rust:6fd29025}"

if ! command -v docker >/dev/null 2>&1; then
    echo "docker is required to build the ActivityWatch image" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git clone --filter=blob:none "$AW_REPO" "$work/src"
git -C "$work/src" checkout "$AW_COMMIT"
git -C "$work/src" submodule update --init --recursive

docker build -f "$work/src/scripts/Dockerfile" -t "$IMAGE" "$work/src"
echo "built $IMAGE from $AW_REPO@$AW_COMMIT (upstream Dockerfile, unmodified)"
