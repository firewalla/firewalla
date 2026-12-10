#!/bin/bash

# prefer the ML-KEM hybrid kex (mlkem768x25519-sha256, FIPS 203) when sshd
# supports it. openssh 9.9 added it but kept sntrup761x25519 first; 10.0 made
# it the default. older sshd (8.9 on ubuntu 22, 9.6 on ubuntu 24) only has
# sntrup761x25519, which is post-quantum but not a NIST standard, so this
# logs the gap and leaves the config alone.

TAG="FIREWALLA:SSHD_PQ_KEX"
SSHD_CONFIG=/etc/ssh/sshd_config
MARKER="Firewalla: prefer mlkem768x25519 kex"
KEX="mlkem768x25519-sha256"

if [[ ! -x /usr/sbin/sshd ]]; then
  logger "$TAG:SKIP:NO_SSHD"
  exit 0
fi

# openssh 9.8 moved kex out of sshd into sshd-session, check both
if ! grep -aqs "$KEX" /usr/sbin/sshd \
    /usr/lib/openssh/sshd-session /usr/libexec/openssh/sshd-session; then
  ver=$(dpkg-query -W -f='${Version}' openssh-server 2>/dev/null)
  logger "$TAG:SKIP:NO_MLKEM_SUPPORT openssh-server=${ver:-unknown} ubuntu=$(lsb_release -rs)"
  exit 0
fi

if grep -q "$MARKER" "$SSHD_CONFIG"; then
  logger "$TAG:SKIP:ALREADY_APPLIED"
  exit 0
fi

# 10.0+ lists it first out of the box, nothing to add
if sudo sshd -T 2>/dev/null | grep -q "^kexalgorithms $KEX,"; then
  logger "$TAG:SKIP:ALREADY_PREFERRED"
  exit 0
fi

sudo cp -a "$SSHD_CONFIG" "$SSHD_CONFIG".bak.mlkem \
  || { logger "$TAG:ERROR:BACKUP_FAILED code $?"; exit 1; }

# insert at the top: keywords take their first obtained value, and anything
# after a Match block would only apply conditionally. ^ prepends to the
# default list instead of replacing it, so nothing a client relies on is lost
sudo sed -i "1i # $MARKER\nKexAlgorithms ^$KEX" "$SSHD_CONFIG" \
  || { logger "$TAG:ERROR:SED_FAILED code $?"; exit 1; }

if ! sudo sshd -t; then
  logger "$TAG:ERROR:CONFIG_TEST_FAILED, reverting"
  sudo cp -a "$SSHD_CONFIG".bak.mlkem "$SSHD_CONFIG"
  exit 1
fi

# reload rather than restart so established sessions survive
if systemctl is-active --quiet sshd; then
  sudo systemctl reload sshd || { logger "$TAG:ERROR:RELOAD_FAILED code $?"; exit 1; }
fi

logger "$TAG:DONE"
