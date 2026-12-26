#!/usr/bin/env bash
# Shared by the independently built bridge and relay. Smoke-test the exact archive loaded into Docker.
set -euo pipefail
tools_dir=$(cd "$(dirname "$0")" && pwd)
node_base_image=$(tr -d '\r\n' < "$tools_dir/node-base-image")
here=$1
service=$(basename "$here")
ref=$2
output=$3
shift 3
mkdir -p "$output"
builder=$(docker buildx create --driver docker-container --bootstrap)
trap 'docker buildx rm "$builder" >/dev/null' EXIT
docker buildx build --builder "$builder" --platform linux/amd64 --tag "$ref" "$@" \
  --build-arg "NODE_BASE_IMAGE=$node_base_image" \
  --output "type=oci,dest=$output/$service.oci.tar" --metadata-file "$output/image-metadata.json" "$here"
skopeo copy --quiet "oci-archive:$output/$service.oci.tar" "docker-daemon:$ref"

run() { docker run --rm --platform linux/amd64 "$@"; }
if [[ "$(run --entrypoint id "$ref" -u)" == 0 ]]; then
  echo "the $service image runs as root" >&2
  exit 1
fi
