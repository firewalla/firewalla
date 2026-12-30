#!/bin/bash

# api_relay / vpn_relay were removed; clean up what they may have left behind

FRP_DIR=/home/pi/firewalla/extension/frp

for name in apiRelay vpnRelay; do
  unit=frpc.$name.service
  if [[ -e /etc/systemd/system/$unit ]]; then
    systemctl disable --now $unit
    rm -f /etc/systemd/system/$unit
    systemctl daemon-reload
  fi
  rm -f $FRP_DIR/frpc.$name.ini $FRP_DIR/frpc.$name.service
done

redis-cli unlink ext.apiRelayService ext.vpnRelayService >/dev/null

exit 0
