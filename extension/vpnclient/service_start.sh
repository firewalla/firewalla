#!/bin/bash

if [ $# -eq 0 ]; then
  logger "OpenVPNClient: No profile ID provided, exit"
  echo "OpenVPNClient: No profile ID provided, exit"
  exit 1
fi

source /home/pi/firewalla/vpn/openvpn_bin.sh

PROFILE_DIR=/home/pi/.firewalla/run/ovpn_profile
LOG_FILE=/var/log/openvpn_client-$1.log

BIN=$FW_OVPN_SYSTEM
# profiles made by another Firewalla box only carry options our server template uses
case "$(jq -r '.subtype // empty' "$PROFILE_DIR/$1.settings" 2>/dev/null)" in
  s2s|cs) BIN=$(fw_openvpn_bin) ;;
esac
echo "$(date '+%F %T') openvpn binary: $BIN" | sudo tee -a "$LOG_FILE" >/dev/null

sudo $BIN --config "$PROFILE_DIR/$1.conf" --script-security 2 --route-noexec --route-up "/home/pi/firewalla/extension/vpnclient/ovpn_remove_pushed_routes.sh $1" --up "/home/pi/firewalla/extension/vpnclient/ovpn_up.sh $1" --status "/var/log/openvpn_client-status-$1.log" 2>&1 | sudo tee -a "$LOG_FILE"
