#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ref=$1
"$here/../tools/build-image.sh" "$here" "$@"

# Use the image entry point with throwaway configuration and no external network.
container=$(docker run --detach --platform linux/amd64 --network none --read-only --tmpfs /tmp:size=16m \
  --env WAKE_DATABASE=/tmp/db --env WAKE_ENABLED=true --env WAKE_CONFIG_FILE=/tmp/apps --env WAKE_KEY_FILE=/tmp/key \
  --volume "$here/smoke.ts:/relay/smoke.ts:ro" "$ref" sh -ec 'node smoke.ts && exec node main.ts')
cleanup() {
  if (( $? != 0 )); then
    docker logs "$container" >&2 || true
  fi
  docker rm --force "$container" >/dev/null
}
trap cleanup EXIT
for attempt in {1..60}; do
  case $(docker inspect --format '{{.State.Running}}:{{.State.Health.Status}}' "$container") in
    true:healthy) break ;;
    true:starting) sleep 1 ;;
    *) echo "relay failed to start" >&2; exit 1 ;;
  esac
done
test "$(docker inspect --format '{{.State.Health.Status}}' "$container")" = healthy
docker exec "$container" node smoke.ts verify
docker stop --signal SIGTERM "$container" >/dev/null
status=$(docker wait "$container")
if [[ "$status" != 0 ]]; then
  echo "relay exited with status $status after SIGTERM, expected 0" >&2
  exit 1
fi
