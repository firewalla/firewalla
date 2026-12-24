#!/bin/bash
# ExecStart of openvpn@.service: run the static openvpn when it is available.

source "$(dirname "$0")/openvpn_bin.sh"

for ((i = 1; i < $#; i++)); do
  [[ ${!i} == --config ]] && j=$((i + 1)) && CONF=${!j}
done

BIN=$(fw_openvpn_bin)
# a config still written by older code (no topology, 1024-bit dh on u18) only runs on the distro
# openvpn; FireMain rewrites it and restarts the server soon after an upgrade
if [[ $BIN != "$FW_OVPN_ASSET" ]] || ! grep -q '^topology ' "$CONF" 2>/dev/null; then
  exec "$FW_OVPN_SYSTEM" "$@"
fi

# 2.7 no longer replies out of the interface a packet came in on; older versions reject this form
EXTRA_ARGS=(--multihome same-interface)
# keep serving clients that cannot negotiate a cipher (2.3, ncp-disable) with the config's --cipher
mapfile -t -O ${#EXTRA_ARGS[@]} EXTRA_ARGS < <(fw_ovpn_cipher_compat_args "$CONF")
exec "$BIN" "$@" "${EXTRA_ARGS[@]}"
