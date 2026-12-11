#!/bin/bash
#
# Runs chrony with NTS sources and a plain NTP fallback, from one rendered chrony.conf on every platform.
#
#   install  asset post-hook: unpack chronyd/chronyc from the chrony asset, clear hold and attempts,
#            set pending. Never touches the running daemon, it may run while FireMain is up.
#   ensure   render chrony.conf and make chrony run on it. Called by prep at boot and by
#            NTPRedirectPlugin while pending exists.
#            ntpd platforms: install our chrony unit (Conflicts=ntp.service) and start it; if chrony
#            does not come up, go back to ntpd and count an attempt, 3 attempts write hold.
#            system chrony (goldplus2, crystal): the drop-in from `dropin` makes chrony read our conf;
#            if chrony does not come up on it, drop the conf so it restarts on the Ubuntu default.
#            The drop-in survives a rollback, so it only selects our conf while this script exists.
#   revert   operator path: go back to ntpd (system chrony: the Ubuntu default conf) and write hold.
#            Binaries, conf, drift and NTS cookies are kept, so clearing hold and `ensure` re-migrates.
#            A hold of either kind expires after HOLD_TTL, see hold_expired.
#   hold-expired  read-only, takes no lock: exit 0 when a hold exists and has expired, 3 when it has not or there is
#            none. FireMain polls it, because ensure drops pending while a hold exists and so nothing else would
#            ever look again. Any other exit code means the script did not run.
#   dropin   before_main_run hook on system chrony platforms: install the ExecStart drop-in, then ensure.

[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"

SELF=/home/pi/firewalla/scripts/chrony_nts.sh
DIR=/home/pi/.firewalla/run/chrony
BIN=$DIR/bin
TARBALL=/home/pi/.firewalla/run/chrony.tar.gz
CONF=$DIR/chrony.conf
SERVERS=$DIR/servers.json
DEFAULTS=/home/pi/firewalla/net2/config.json
LOCK=$DIR/lock
HOLD=$DIR/hold
ATTEMPTS=$DIR/attempts
PENDING=$DIR/pending
MAX_ATTEMPTS=3
HOLD_TTL=$((72 * 3600))

UNIT_SRC=/home/pi/firewalla/extension/chrony/chrony.service
UNIT=/etc/systemd/system/chrony.service
LINKS="/usr/local/bin/chronyd /usr/local/bin/chronyc"

SYSTEM_CHRONYD=/usr/sbin/chronyd
SYSTEM_CHRONYC=/usr/bin/chronyc
SYSTEM_STARTER=/usr/lib/systemd/scripts/chronyd-starter.sh
DROPIN_NAME=chrony.service.d/20-firewalla-nts.conf
RO_ROOT=/media/root-ro

log() {
  logger -t chrony_nts "$*"
  echo "$*"
}

system_chrony() {
  [[ -x $SYSTEM_CHRONYD ]]
}

chronyc_bin() {
  if system_chrony; then echo $SYSTEM_CHRONYC; else echo $BIN/chronyc; fi
}

lock() {
  install -d -o pi -g pi "$DIR"
  exec 9>>"$LOCK"
  chown pi:pi "$LOCK"
  flock -w 180 9 || { log "timed out waiting for $LOCK"; exit 1; }
}

binaries_ok() {
  "$BIN/chronyd" -v >/dev/null 2>&1 && "$BIN/chronyc" -v >/dev/null 2>&1
}

# unpack next to bin and swap whole directories, so a bad or partial tarball never replaces working binaries
unpack() {
  local tmp
  [[ -f $TARBALL ]] || return 1
  tmp=$(mktemp -d "$DIR/bin.new.XXXXXX") || return 1
  if ! tar -xzf "$TARBALL" -C "$tmp" || ! "$tmp/chronyd" -v >/dev/null 2>&1 || ! "$tmp/chronyc" -v >/dev/null 2>&1; then
    log "$TARBALL does not hold working chronyd and chronyc, binaries left as they were"
    rm -rf "$tmp"
    return 1
  fi
  chmod 755 "$tmp" "$tmp/chronyd" "$tmp/chronyc"
  # newer than chronyd.pid tells ensure that the running daemon is an older binary
  touch "$tmp/chronyd"
  chown -R pi:pi "$tmp"
  rm -rf "$BIN.old"
  [[ -d $BIN ]] && mv "$BIN" "$BIN.old"
  mv "$tmp" "$BIN" && rm -rf "$BIN.old"
}

# host names only: they are written into chrony.conf, and servers.json may come from cloud config
hosts() {
  jq -r --arg k "$2" '(.[$k] // [])[] | strings | select(test("^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$"))' <<< "$1"
}

render() {
  local out=$1 list state h
  # servers.json is written by FireMain; at early boot it may not exist yet
  list=$(jq -ce 'select(type == "object")' "$SERVERS" 2>/dev/null) || list=$(jq -c '.ntp.nts // {}' "$DEFAULTS")
  # the system unit runs chronyd as _chrony with a read-only /home, so its state stays in /var/lib/chrony
  if system_chrony; then state=/var/lib/chrony; else state=$DIR; fi
  {
    echo "# written by /home/pi/firewalla/scripts/chrony_nts.sh, local changes are overwritten"
    # authenticated sources are preferred and trusted, plain ones take over only while none of them is
    # selectable; trust keeps a few forged plain sources from outvoting the NTS sources still reachable
    echo "authselectmode ignore"
    for h in $(hosts "$list" servers); do echo "server $h iburst nts prefer trust"; done
    for h in $(hosts "$list" plain); do echo "server $h iburst"; done
    echo "sourcedir /run/chrony-dhcp"
    if system_chrony; then
      echo "driftfile $state/chrony.drift"
      echo "ntsdumpdir $state"
    else
      echo "driftfile $state/drift"
      echo "ntsdumpdir $state/nts"
    fi
    echo "makestep 1.0 3"
    echo "rtcsync"
    # keep serving LAN clients when no upstream is reachable, NTP intercept relies on it
    echo "local stratum 10"
    echo "allow"
  } > "$out"
  grep -q '^server ' "$out"
}

# a revert, or an ensure cut short after the conf was written, leaves chronyd on another conf while ours is unchanged
on_conf() {
  pgrep -a -x chronyd | grep -qF -- "-f $CONF"
}

# 0 when chrony is up on our conf, owns udp/123 and answers chronyc; whether it has synced yet does not matter
healthy() {
  local i
  for i in $(seq 15); do
    if systemctl -q is-active chrony && on_conf && ss -lunp 'sport = :123' | grep -q chronyd && "$(chronyc_bin)" -n tracking >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

count_failure() {
  local n
  n=$(( $(cat "$ATTEMPTS" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$ATTEMPTS"
  if (( n >= MAX_ATTEMPTS )); then
    echo "$n failed attempts, $(date -Is)" > "$HOLD"
    rm -f "$PENDING"
    log "chrony failed $n times, hold written, staying on the fallback until a new chrony asset arrives"
  else
    # NTPRedirectPlugin retries on its next tick
    touch "$PENDING"
    chown pi:pi "$PENDING"
    log "chrony failed (attempt $n of $MAX_ATTEMPTS)"
  fi
}

succeeded() {
  rm -f "$ATTEMPTS" "$PENDING"
}

# writes the conf, returns 0 when its content changed
update_conf() {
  local tmp=$CONF.tmp
  if ! render "$tmp"; then
    log "no usable NTP server in $SERVERS or $DEFAULTS"
    rm -f "$tmp"
    return 2
  fi
  chown pi:pi "$tmp"
  chmod 644 "$tmp"
  if cmp -s "$tmp" "$CONF"; then
    rm -f "$tmp"
    return 1
  fi
  mv "$tmp" "$CONF"
  return 0
}

to_ntpd() {
  systemctl stop chrony
  systemctl reset-failed chrony 2>/dev/null
  rm -f "$UNIT" $LINKS
  systemctl daemon-reload
  # removing our unit also removed the image's mask, which hid a packaged chrony unit
  systemctl list-unit-files chrony.service 2>/dev/null | grep -q '^chrony.service' && systemctl mask chrony
  systemctl start ntp
}

ensure_bundled() {
  local restart=""
  if ! binaries_ok && ! unpack; then
    # no asset, or none usable: nothing to migrate to
    rm -f "$PENDING"
    return 0
  fi
  update_conf
  case $? in
    0) restart=1 ;;
    2) rm -f "$PENDING"; return 1 ;;
  esac
  if ! cmp -s "$UNIT_SRC" "$UNIT"; then
    # unmask first: on some images the unit is a symlink to /dev/null, and cp would write into it
    rm -f "$UNIT"
    cp "$UNIT_SRC" "$UNIT"
    systemctl daemon-reload
    restart=1
  fi
  install -d -o pi -g pi -m 750 "$DIR/nts"
  ln -sfn "$BIN/chronyd" /usr/local/bin/chronyd
  ln -sfn "$BIN/chronyc" /usr/local/bin/chronyc
  { systemctl -q is-active chrony && on_conf; } || restart=1
  [[ $BIN/chronyd -nt /run/chrony/chronyd.pid ]] && restart=1
  if [[ -n $restart ]]; then
    # Conflicts=ntp.service stops ntpd
    systemctl restart chrony
  fi
  if healthy; then
    [[ -n $restart ]] && log "chrony running with NTS sources, ntpd stopped"
    succeeded
    return 0
  fi
  to_ntpd
  count_failure
  return 1
}

ensure_system() {
  local restart=$1
  update_conf
  case $? in
    0) restart=1 ;;
    2) rm -f "$PENDING"; return 1 ;;
  esac
  if [[ ! -e /etc/systemd/system/$DROPIN_NAME ]]; then
    # the before_main_run hook installs the drop-in and comes back here
    rm -f "$PENDING"
    return 0
  fi
  { systemctl -q is-active chrony && on_conf; } || restart=1
  [[ -n $restart ]] && systemctl restart chrony
  if healthy; then
    [[ -n $restart ]] && log "chrony running on $CONF"
    succeeded
    return 0
  fi
  # the drop-in falls back to /etc/chrony/chrony.conf when ours is missing
  rm -f "$CONF"
  systemctl restart chrony
  count_failure
  return 1
}

# a hold stops migration for HOLD_TTL, from failed attempts and from revert alike; system chrony boxes get
# no asset that would clear it. A hold dated in the future means the clock was wrong when it was written.
# 1 when there is no hold, so the same test serves ensure and the hold-expired subcommand.
hold_expired() {
  local mtime now
  mtime=$(stat -c %Y "$HOLD" 2>/dev/null) || return 1
  now=$(date +%s)
  (( mtime > now || now - mtime > HOLD_TTL ))
}

ensure() {
  if [[ -e $HOLD ]] && hold_expired; then
    log "$HOLD is older than $((HOLD_TTL / 3600)) hours or dated in the future, clearing it"
    rm -f "$HOLD" "$ATTEMPTS"
  fi
  if [[ -e $HOLD ]]; then
    log "$HOLD present, not migrating"
    rm -f "$PENDING"
    return 0
  fi
  if system_chrony; then ensure_system "$1"; else ensure_bundled; fi
}

install_asset() {
  unpack || return 1
  rm -f "$HOLD" "$ATTEMPTS"
  touch "$PENDING"
  chown pi:pi "$PENDING"
  log "chrony asset unpacked, migration pending"
}

revert() {
  touch "$HOLD"
  rm -f "$PENDING"
  if system_chrony; then
    systemctl restart chrony
    log "reverted to the default chrony.conf, hold written"
  else
    to_ntpd
    log "reverted to ntpd, hold written"
  fi
}

dropin_content() {
  # chrony reads our conf unless it is missing, on hold or this branch has no $SELF (the drop-in
  # outlives a rollback, and an older branch neither renders nor maintains our conf); $$ is a literal $ for systemd
  cat <<EOS
# Written by $SELF: chrony reads $CONF
# unless it is missing, $HOLD exists or $SELF is gone, then the Ubuntu default /etc/chrony/chrony.conf.
[Service]
ExecStart=
ExecStart=!/bin/sh -c 'c=$CONF; { [ -s "\$\$c" ] && [ ! -e $HOLD ] && [ -x $SELF ]; } || c=/etc/chrony/chrony.conf; exec $SYSTEM_STARTER -n \$\$DAEMON_OPTS -f "\$\$c"'
EOS
}

dropin() {
  local live=/etc/systemd/system/$DROPIN_NAME file=$RO_ROOT/etc/systemd/system/$DROPIN_NAME writable content
  [[ -x $SYSTEM_STARTER ]] || exit 0
  content=$(dropin_content)
  if [[ -e $file && -e $live ]]; then
    ensure
    return
  fi
  # write the live copy through the overlay first: a file put only into the lower layer under a mounted
  # overlay may stay invisible in /etc until reboot, after prep's ensure has already looked it up
  if [[ ! -e $live ]]; then
    mkdir -p "$(dirname "$live")"
    echo "$content" > "$live"
  fi
  # the lower layer keeps it across reboots; an existing one is never overwritten
  if [[ ! -e $file ]]; then
    mount -t ext4 | grep "$RO_ROOT" | awk '{print $6}' | grep -q -w rw
    writable=$?
    if [[ $writable -ne 0 ]]; then
      mount -o remount,rw "$RO_ROOT" || exit 1
    fi
    mkdir -p "$(dirname "$file")"
    echo "$content" > "$file"
    if [[ $writable -ne 0 ]]; then
      mount -o remount,ro "$RO_ROOT"
    fi
    log "installed $file"
  fi
  systemctl daemon-reload
  ensure 1
}

case $1 in
  install) lock; install_asset ;;
  ensure) lock; ensure ;;
  revert) lock; revert ;;
  hold-expired) hold_expired || exit 3 ;;
  dropin) system_chrony || exit 0; lock; dropin ;;
  *) echo "usage: $0 install|ensure|revert|hold-expired|dropin" >&2; exit 2 ;;
esac
