#!/usr/bin/env bash
# Build the custom Hub/Sensor images. PUSH=1 publishes multi-architecture images.
set -euo pipefail
cd "$(dirname "$0")"

usage() { echo "usage: [PUSH=1] ./build-images.sh [tag]"; }
[[ ${1:-} == -h || ${1:-} == --help ]] && { usage; exit 0; }
[[ $# -le 1 ]] || { usage >&2; exit 1; }

TAG=${1:-${HONEYPOT_IMAGE_TAG:-0.3.7}}
REGISTRY=${HONEYPOT_IMAGE_REGISTRY:-ghcr.io/stimulantsec}
REGISTRY=${REGISTRY%/}
PUSH=${PUSH:-0}
PLATFORMS=${PLATFORMS:-}
PROGRESS=${PROGRESS:-auto}

[[ $TAG =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || { echo "invalid image tag: $TAG" >&2; exit 1; }
[[ $PUSH == 0 || $PUSH == 1 ]] || { echo "PUSH must be 0 or 1" >&2; exit 1; }
if [[ $PUSH == 1 ]]; then
  PLATFORMS=${PLATFORMS:-linux/amd64,linux/arm64}
  OUTPUT=(--push)
else
  OUTPUT=(--load)
fi

services=(
  honeypot-analyzer:hub/analyzer
  honeypot-catchall:sensor/catchall
  honeypot-fetcher:sensor/fetcher
)
for service in "${services[@]}"; do
  name=${service%%:*}
  context=${service#*:}
  image=$REGISTRY/$name:$TAG
  echo "==> Building $image"
  cmd=(docker buildx build "--progress=$PROGRESS" "--tag=$image" "--file=$context/Dockerfile"
    "--label=org.opencontainers.image.source=https://github.com/stimulantsec/honeypot"
    "--label=org.opencontainers.image.version=$TAG")
  [[ -z $PLATFORMS ]] || cmd+=("--platform=$PLATFORMS")
  cmd+=("${OUTPUT[@]}" "$context")
  "${cmd[@]}"
done
