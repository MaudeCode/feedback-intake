#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ref=$1
"$here/../tools/build-image.sh" "$here" "$@"

# The container has no directory for temporary files.
docker run --rm --platform linux/amd64 --network none --read-only --tmpfs /data:mode=1777 \
  --volume "$here/smoke.ts:/relay/smoke.ts:ro" "$ref" node smoke.ts fill

# Relays share a volume, as on the host: throwaway configuration, no external network.
volume=$(docker volume create)
relays=()
cleanup() {
  if (( $? != 0 )); then
    for relay in "${relays[@]}"; do docker logs "$relay" >&2 || true; done
  fi
  docker rm --force "${relays[@]}" >/dev/null
  docker volume rm "$volume" >/dev/null
}
trap cleanup EXIT
start() {
  relays+=("$(docker run --detach --platform linux/amd64 --network none --read-only --volume "$volume:/tmp" \
    --env WAKE_DATABASE=/tmp/db --env WAKE_ENABLED=true --env WAKE_CONFIG_FILE=/tmp/apps --env WAKE_KEY_FILE=/tmp/key \
    --volume "$here/smoke.ts:/relay/smoke.ts:ro" "$1" sh -ec '[ -e /tmp/apps ] || node smoke.ts; exec node main.ts')")
  for _ in {1..60}; do
    case $(docker inspect --format '{{.State.Running}}:{{.State.Health.Status}}' "${relays[-1]}") in
      true:healthy) return ;;
      true:starting) sleep 1 ;;
      *) break ;;
    esac
  done
  echo "$1 failed to start" >&2
  exit 1
}

# A release replaces one relay at a time, so its version and the last one use the database together.
previous=${PREVIOUS_RELAY:-ghcr.io/maudecode/feedback-relay:$(
  skopeo list-tags docker://ghcr.io/maudecode/feedback-relay | jq --raw-output '.Tags[]' | sort --version-sort | tail -1
)}
start "$previous"
docker exec "${relays[0]}" node smoke.ts register
start "$ref"
docker exec "${relays[1]}" node smoke.ts refresh
docker exec "${relays[0]}" node smoke.ts refresh unsubscribe

docker stop --signal SIGTERM "${relays[1]}" >/dev/null
status=$(docker wait "${relays[1]}")
if [[ "$status" != 0 ]]; then
  echo "relay exited with status $status after SIGTERM, expected 0" >&2
  exit 1
fi

# Docker restarts a relay that exits, so one that lost its storage must not keep running.
start "$ref"
docker exec "${relays[2]}" node -e 'new (require("node:sqlite").DatabaseSync)("/tmp/db").exec("DROP TABLE subs")'
status=$(timeout 60 docker wait "${relays[2]}")
if [[ "$status" != 2 ]]; then
  echo "relay exited with status $status after its storage failed, expected 2" >&2
  exit 1
fi
