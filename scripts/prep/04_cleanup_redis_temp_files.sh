#!/bin/bash

REDIS_DIR=/data/redis

for f in "$REDIS_DIR"/temp-*.rdb; do
  [[ -f "$f" ]] || continue
  [[ "$(basename "$f")" =~ ^temp-([0-9]+)\.rdb$ ]] || continue
  pid=${BASH_REMATCH[1]}
  [[ -d /proc/$pid ]] && continue
  rm -f "$f"
done

exit 0
