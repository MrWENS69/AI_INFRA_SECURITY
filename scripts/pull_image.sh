#!/usr/bin/env bash
# Pull container images, trying each again when the registry does not answer (#478).
#
#   scripts/pull_image.sh IMAGE [IMAGE...]
#
# A job of the CI failed on a change that touched no code: the runner could not resolve the registry once, while
# `docker run` pulled a pinned image. Downloads are tried again on such an error; so are image pulls, here:
# three tries, a pause between. The reference is pulled as given, so an image pinned by digest stays pinned.
# CONTAINER_ENGINE names the engine (docker by default), PULL_PAUSE the seconds of the first pause (10).
set -euo pipefail

ENGINE="${CONTAINER_ENGINE:-docker}"
PAUSE="${PULL_PAUSE:-10}"

if [ "$#" -eq 0 ]; then
  echo "usage: scripts/pull_image.sh IMAGE [IMAGE...]" >&2
  exit 2
fi
for image in "$@"; do
  for attempt in 1 2 3; do
    if "$ENGINE" pull -q "$image"; then
      continue 2
    fi
    echo "pull of $image failed (try $attempt of 3)" >&2
    if [ "$attempt" -lt 3 ]; then
      sleep $((attempt * PAUSE))
    fi
  done
  echo "could not pull $image after 3 tries" >&2
  exit 1
done
