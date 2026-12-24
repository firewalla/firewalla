#! /usr/bin/env bash

FWCANARY_FLAG="/home/pi/.firewalla/config/.no_upgrade_canary"
FWCANARY_FORCE="/home/pi/.firewalla/config/.force_upgrade_canary"

rm -f $FWCANARY_FLAG

logger "FIREWALLA:UPGRADE_CANARY:START"

if [[ -e $FWCANARY_FORCE ]]; then
  echo "======= FIREWALLA CANARY ALL UPGRADE BECAUSE OF FLAG $FWCANARY_FORCE ======="
  rm -f $FWCANARY_FORCE
  exit 0
fi

err() {
  echo "ERROR: $@" >&2
}

: ${FIREWALLA_HOME:=/home/pi/firewalla}
source ${FIREWALLA_HOME}/platform/platform.sh

[ -s ~/.fwrc ] && source ~/.fwrc
[ -s ${FIREWALLA_HOME}/scripts/network_settings.sh ] && source ${FIREWALLA_HOME}/scripts/network_settings.sh

## CANARY DEPLOYMENT RATIO CONFIG PATH
pushd ${FIREWALLA_HOME}
sudo chown -R pi ${FIREWALLA_HOME}/.git
FW_BRANCH=$(git rev-parse --abbrev-ref HEAD)
popd

: ${FW_ENDPOINT:=$(get_cloud_endpoint)}
FW_VERSION=$(cat $FIREWALLA_HOME/net2/config.json | jq .version)
FW_URL="${FW_ENDPOINT}?type=box_update&model=${FIREWALLA_PLATFORM}&branch=${FW_BRANCH}&version=${FW_VERSION}"
# printf is a shell builtin: the header reaches curl on stdin, never as a process argument
pause=$(printf 'Authorization: Bearer %s\n' "$(redis-cli hget sys:ept token)" | curl -s --max-time 5 -H @- "$FW_URL" | jq 'if (. | length) > 0 then .[0].pause else null end')
if [ "$pause" == "true" ];
then
    echo "======= FIREWALLA CANARY NO UPGRADING FOR CLOUD DECISION (pause=$pause)======="
    echo $(date +%s) > ${FWCANARY_FLAG}
else
    echo "======= FIREWALLA CANARY UPGRADING (pause=$pause)======="
fi

logger "FIREWALLA:UPGRADE_CANARY:END"