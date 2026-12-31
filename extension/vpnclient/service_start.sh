#!/bin/bash

if [ $# -eq 0 ]; then
  logger "OpenVPNClient: No profile ID provided, exit"
  echo "OpenVPNClient: No profile ID provided, exit"
  exit 1
fi

source /home/pi/firewalla/vpn/openvpn_bin.sh

PROFILE_DIR=/home/pi/.firewalla/run/ovpn_profile
PROFILE=$PROFILE_DIR/$1.ovpn
CONF=$PROFILE_DIR/$1.conf
LOG_FILE=/var/log/openvpn_client-$1.log
# sha256 of the profile this runtime config was generated from (OpenVPNClient writes it)
REV=$(sed -n 's/^# fw-profile-sha256 //p' "$CONF" 2>/dev/null)
# "<profile sha256> <reason> [detail]" pins that profile to the distro openvpn until the profile is
# saved again (saving clears it) or support removes it.
USE_SYSTEM_FILE=$PROFILE_DIR/$1.use_system
SAVED_FILES=("$PROFILE" "$PROFILE_DIR/$1.password" "$PROFILE_DIR/$1.userpass")
use_system() {
  [[ -n $REV && $REV == "$(sha256sum "$PROFILE" 2>/dev/null | cut -d' ' -f1)" ]] || return
  # a save since this run started (a password alone keeps the sha256) makes its result stale
  local f
  for f in "${SAVED_FILES[@]}"; do
    [[ -e $f ]] && (( $(stat -c %Y "$f") >= START )) && return 1
  done
  # a pin already there for this profile, support's included, stays
  [[ $(cut -d' ' -f1 "$USE_SYSTEM_FILE" 2>/dev/null) == "$REV" ]] && return 1
  echo "$REV $*" | sudo -u pi tee "$USE_SYSTEM_FILE" >/dev/null
}

BIN=$(fw_openvpn_bin)
EXTRA_ARGS=()
THIRD_PARTY=
WHY=
# profiles made by another Firewalla box only carry options our server template uses
case "$(jq -r '.subtype // empty' "$PROFILE_DIR/$1.settings" 2>/dev/null)" in
  s2s|cs) ;;
  *)
    THIRD_PARTY=1
    # The static openvpn is tried first: an option it refuses makes it exit on start, and the
    # check after the run below moves the profile to the distro openvpn.
    PINNED=
    # with the static build unavailable the pins are left alone: a distro run says nothing about it
    if [[ -n $REV && $BIN == "$FW_OVPN_ASSET" && $(cut -d' ' -f1 "$USE_SYSTEM_FILE" 2>/dev/null) == "$REV" ]]; then
      PINNED=$(cut -s -d' ' -f2- "$USE_SYSTEM_FILE")
      PINNED=${PINNED:-manual}
      WHY="pinned: $PINNED"
    fi
    if [[ -z $REV ]]; then
      # a config written by older code ran on the distro openvpn; keep that until FireMain rewrites it
      BIN=$FW_OVPN_SYSTEM; WHY="config from older code"
    elif [[ -n $PINNED ]]; then
      BIN=$FW_OVPN_SYSTEM
    elif [[ $BIN == "$FW_OVPN_ASSET" ]]; then
      # put back what the distro 2.4 / 2.5 did by default: accept compression pushed by the
      # server, and keep the profile's cipher usable
      fw_ovpn_conf_lines "$CONF" | grep -qE '^allow-compression( |$)' || EXTRA_ARGS+=(--allow-compression asym)
      mapfile -t -O ${#EXTRA_ARGS[@]} EXTRA_ARGS < <(fw_ovpn_cipher_compat_args "$CONF")
    fi
    ;;
esac
echo "$(date '+%F %T') openvpn binary: $BIN${WHY:+ ($WHY)}" | sudo tee -a "$LOG_FILE" >/dev/null

START=$(date +%s)
sudo $BIN --config "$CONF" --script-security 2 --route-noexec --route-up "/home/pi/firewalla/extension/vpnclient/ovpn_remove_pushed_routes.sh $1" --up "/home/pi/firewalla/extension/vpnclient/ovpn_up.sh $1" --status "/var/log/openvpn_client-status-$1.log" "${EXTRA_ARGS[@]}" 2>&1 | sudo tee -a "$LOG_FILE"
RC=${PIPESTATUS[0]}

# A quick non-zero exit of the static build is a refused start (a stop exits 0, and the messages
# can be muted by the profile): the profile stays on the distro openvpn from the next start
if [[ -n $THIRD_PARTY && $BIN == "$FW_OVPN_ASSET" && $RC -ne 0 ]] && (( $(date +%s) - START < 15 )) && use_system new_openvpn_start_failed; then
  echo "$(date '+%F %T') static openvpn refused the profile, using $FW_OVPN_SYSTEM from now on" | sudo tee -a "$LOG_FILE" >/dev/null
fi

# the exit status of openvpn, not of tee, so systemd sees a failed start
exit $RC
