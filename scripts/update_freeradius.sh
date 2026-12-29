#!/bin/bash

: ${FIREWALLA_HOME:=/home/pi/firewalla}
: ${FIREWALLA_HIDDEN:=/home/pi/.firewalla}
source ${FIREWALLA_HOME}/platform/platform.sh

# containers of the freeradius compose service (pass -a to include stopped ones); found by label because
# the name depends on the compose version: v1 freeradius_freeradius_1, v2 freeradius-freeradius-1
function freeradius_containers() {
    sudo docker ps "$@" --format '{{.Names}}' \
        --filter label=com.docker.compose.project=freeradius \
        --filter label=com.docker.compose.service=freeradius
}

# the running freeradius container, empty if none
function freeradius_container() {
    freeradius_containers | head -1
}

if [ -f ~/.fwrc ]; then
  source ~/.fwrc
fi

image=""
image_tag=""

# override image_tag from command line
if [ -n "$1" ]; then
  image_tag=$1
fi

function cleanup_dangling_images() {
    sudo docker images --filter "reference=public.ecr.aws/a0j1s2e9/freeradius*" -f "dangling=true" -q | xargs -t -r sudo docker rmi
}

# shared with extension/freeradius/freeradius.js so cron and firemain honor the same backoff window
BACKOFF_KEY="freeradius:image:pull:backoff"
DISK_FAULT_RE='failed to extract layer|failed to convert whiteout|failed to register layer|operation not permitted|no space left on device|input/output error|read-only file system'

# epoch milliseconds
function now_ms() { echo $(( $(date +%s%N) / 1000000 )); }

function in_pull_backoff() {
    local state next_ts now max
    state=$(redis-cli --raw get "$BACKOFF_KEY" 2>/dev/null)
    [ -z "$state" ] && return 1
    next_ts=$(echo "$state" | jq -r '.nextTs // 0' 2>/dev/null)
    now=$(now_ms)
    max=$(( now + 7 * 24 * 3600 * 1000 ))  # cap is 24h; anything further is corrupt (e.g. nanosecond ts)
    # delete malformed, nonnumeric, or implausibly-future timestamps and self-heal
    if ! [[ "$next_ts" =~ ^[0-9]+$ ]] || [ "$next_ts" -gt "$max" ]; then
        redis-cli del "$BACKOFF_KEY" >/dev/null 2>&1
        return 1
    fi
    [ "$now" -lt "$next_ts" ]
}

function record_pull_failure() {
    local out="$1" disk_fault=false attempts base cap delay next_ts i
    echo "$out" | grep -qiE "$DISK_FAULT_RE" && disk_fault=true
    attempts=$(redis-cli --raw get "$BACKOFF_KEY" 2>/dev/null | jq -r '.attempts // 0' 2>/dev/null)
    attempts=$(( ${attempts:-0} + 1 ))
    if $disk_fault; then base=3600000; cap=86400000; else base=300000; cap=3600000; fi  # disk 1h..24h, transient 5m..1h
    delay=$base
    for (( i=1; i<attempts; i++ )); do delay=$(( delay * 2 )); done
    [ "$delay" -gt "$cap" ] && delay=$cap
    next_ts=$(( $(now_ms) + delay ))
    redis-cli set "$BACKOFF_KEY" "{\"attempts\":$attempts,\"diskFault\":$disk_fault,\"nextTs\":$next_ts}" >/dev/null 2>&1
    echo "pull failed (disk_fault=$disk_fault), backing off $(( delay / 60000 ))min"
}

# stop then disable to prevent image pull loop
function disable_compose_service() {
    sudo systemctl stop docker-compose@freeradius >/dev/null 2>&1
    sudo systemctl disable docker-compose@freeradius >/dev/null 2>&1
}

function clear_pull_backoff() {
    redis-cli del "$BACKOFF_KEY" >/dev/null 2>&1
    # re-enable only if the feature wants the service; don't force-enable when it's off
    if [ "$(redis-cli hget sys:features freeradius_server)" == "1" ]; then
        sudo systemctl enable docker-compose@freeradius >/dev/null 2>&1
    fi
}

function wait_for_freeradius_start() {
    local timeout=60
    local start_time=$(date +%s)
    while [ -z "$(freeradius_container)" ]; do
        local current_time=$(date +%s)
        local elapsed=$((current_time - start_time))
        if [ $elapsed -ge $timeout ]; then
            echo "Timeout waiting for freeradius server to start after ${timeout}s"
            break
        fi
        sleep 5
    done
    if [ -z "$(freeradius_container)" ]; then
        echo "Freeradius server is not running"
        return 1
    else
        echo "Freeradius server is running"
        return 0
    fi
}

# get image tag
function get_image_tag() {
  # test/debug override from ~/.fwrc
  if [[ -n "$RADIUS_TAG" ]]; then
    if [[ "$RADIUS_TAG" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
      image_tag=$RADIUS_TAG
      return
    fi
    echo "Ignoring invalid RADIUS_TAG in ~/.fwrc" >&2
  fi
  image_tag=$(redis-cli hget policy:system freeradius_server | jq -r '.options.image_tag // empty')
  # the policy is set from the app or MSP: the tag goes into docker and sed commands below
  if [[ -n "$image_tag" && ! "$image_tag" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
    echo "Ignoring invalid image_tag in the policy" >&2
    image_tag=""
  fi
  if [ -z "$image_tag" ]; then
      image_tag=$(get_release_type|tail -n 1)
      if [[ "$image_tag" == "dev" || "$image_tag" == "unknown" ]]; then
        image_tag="dev"
      fi
  fi
}

function get_image() {
  if [[ "$image_tag" == "dev" || "$image_tag" == "test" ]]; then
    image="public.ecr.aws/a0j1s2e9/freeradius-dev:${image_tag}"
  elif [[ -n "$RADIUS_REPO" ]]; then
    image="${RADIUS_REPO}:${image_tag}"
  else
    image="public.ecr.aws/a0j1s2e9/freeradius:${image_tag}"
  fi
}

COMPOSE_FILE="/home/pi/.firewalla/run/docker/freeradius/docker-compose.yml"

function update_compose_image_if_needed() {
  if [ ! -f "$COMPOSE_FILE" ]; then
    return 0
  fi
  COMPOSE_IMAGE=$(grep "image: " "$COMPOSE_FILE" | head -1 | awk '{print $2}' | tr -d "'\"")
  COMPOSE_IMAGE_TAG="${COMPOSE_IMAGE##*:}"
  if [[ "$COMPOSE_IMAGE" == "$image" || "$COMPOSE_IMAGE_TAG" == "latest" ]]; then
    return 0
  fi
  sed -i -E "s|^([[:space:]]*image:).*|\1 '${image}'|" "$COMPOSE_FILE"
  echo "docker-compose.yml image updated from ${COMPOSE_IMAGE} to ${image}"
}

if [ -z "$image_tag" ]; then
  get_image_tag
fi
get_image

cleanup_dangling_images

echo "checking current image ${image}"
current_image=$(sudo docker images --format "{{.ID}}" --filter "reference=${image}")
if [ -z "$current_image" ]; then
  echo "image ${image} not found"
fi

if in_pull_backoff; then
  echo "in image-pull backoff window, skipping docker pull"
  # during backoff, disable the unit to stop the pull/start loop unless a container is serving
  if [ -z "$(freeradius_container)" ]; then
    echo "no freeradius container running, disabling docker-compose@freeradius during backoff"
    disable_compose_service
    exit 0
  fi
else
  echo "pulling image ${image}"
  pull_out=$(sudo docker pull ${image} 2>&1)
  pull_rc=$?
  echo "$pull_out"
  if [ $pull_rc -ne 0 ]; then
    echo "failed to pull image ${image}"
    record_pull_failure "$pull_out"
  else
    echo "image ${image} pulled successfully"
    clear_pull_backoff
  fi
fi

new_image=$(sudo docker images --format "{{.ID}}" --filter "reference=${image}")
if [ -z "$new_image" ]; then
  echo "image ${image} not found"
  # stop then disable only if no freeradius container is running
  if [ -z "$(freeradius_container)" ]; then
    disable_compose_service
  fi
  exit 1
fi

updated=false
if [[ "$current_image" == "$new_image" ]]; then
  echo "image ${image} is up to date"
else 
  updated=true
  echo "image ${image} is updated"
fi

# restart freeradius server if feature is on
feature_on=$(redis-cli hget sys:features freeradius_server)

# check if freeradius server is running on expected image
if [[ "$feature_on" == "1" ]]; then
    if [ -f "$COMPOSE_FILE" ]; then
      COMPOSE_IMAGE=$(grep "image: " "$COMPOSE_FILE" | head -1 | awk '{print $2}' | tr -d "'\"")
      COMPOSE_IMAGE_TAG="${COMPOSE_IMAGE##*:}"
    fi
    running_image_full=$(sudo docker inspect --format='{{.Image}}' "$(freeradius_container)" 2>/dev/null)
    running_image=$(echo "$running_image_full" | sed 's/sha256://' | cut -c1-12)
    if [[ -n "$running_image" && "$running_image" != "$new_image" && "$COMPOSE_IMAGE_TAG" != "latest" ]]; then
      echo "running freeradius container is not on latest image (running on ${running_image}), updating to ${new_image}"
      updated=true
    fi

    update_compose_image_if_needed

    if [[ "$updated" == "true" ]]; then
        sudo systemctl restart docker-compose@freeradius
        # check if freeradius server is running
        if [ $? -ne 0 ]; then
            echo "failed to restart freeradius server"
        else
            echo "freeradius server restarted successfully"
            wait_for_freeradius_start
            if [ $? -ne 0 ]; then
                echo "failed to wait for freeradius server to start"
            fi
        fi
    fi
else 
    # check if any freeradius container is running then delete
    echo "feature disabled, checking to delete running freeradius container"
    tags=$(sudo docker images --filter "reference=public.ecr.aws/a0j1s2e9/freeradius*" --format "{{.Repository}}:{{.Tag}}")
    for tag in $tags; do
        sudo docker ps -a -q -f "ancestor=$tag" | xargs -t -r sudo docker rm -f
    done
    echo "remaining freeradius containers cleaned up"
fi

# cleanup unexpected containers
# one listing with labels: a failed or empty query removes nothing, and a concurrent restart can't split the lists
sudo docker ps -a -f "ancestor=${image}" --format '{{.Names}} {{.Label "com.docker.compose.project"}}/{{.Label "com.docker.compose.service"}}' \
  | awk '$2 != "freeradius/freeradius" {print $1}' | xargs -t -r sudo docker rm -f
echo "unexpected containers cleaned up"

# remove other freeradius images except the current image
echo "cleaning up image tags"
tags=$(sudo docker images --filter "reference=public.ecr.aws/a0j1s2e9/freeradius*" --format "{{.Repository}}:{{.Tag}}" | grep -v ${image} | grep -v "none")
for tag in $tags; do
  echo "docker rmi ${tag}"
  sudo docker rmi $tag
done

# remove all dangling images
cleanup_dangling_images
echo "dangling images removed"

exit 0
