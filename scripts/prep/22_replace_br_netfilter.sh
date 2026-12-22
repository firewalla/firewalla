#!/bin/bash

# the br_netfilter in the image breaks NAT hairpin between two devices behind the same bridge port, load the fixed build instead

: ${FIREWALLA_HOME:=/home/pi/firewalla}
source ${FIREWALLA_HOME}/platform/platform.sh

TAG="FIREWALLA:BR_NETFILTER"
KERNEL_RELEASE=$(uname -r)
BUNDLED_KO=${FW_PLATFORM_CUR_DIR}/files/kernel_modules/${KERNEL_RELEASE}/br_netfilter.ko
INSTALLED_KO=/lib/modules/${KERNEL_RELEASE}/kernel/net/bridge/br_netfilter.ko

if [[ ! -f $BUNDLED_KO ]]; then
  exit 0
fi

if ! unsignedModuleAllowed; then
  logger "$TAG:SKIP:UNSIGNED_MODULE_NOT_ALLOWED"
  exit 0
fi

sudo modprobe br_netfilter
if tls_module_matches_ko br_netfilter "$BUNDLED_KO"; then
  exit 0
fi

# keep the one from the image, swapKernelModule goes back to it if the fixed build does not load
if [[ ! -f ${INSTALLED_KO}.orig ]]; then
  sudo cp "$INSTALLED_KO" "${INSTALLED_KO}.orig"
fi
sudo cp "$BUNDLED_KO" "$INSTALLED_KO"

if swapKernelModule br_netfilter "$INSTALLED_KO"; then
  logger "$TAG:REPLACED"
else
  logger "$TAG:FAILED"
fi
