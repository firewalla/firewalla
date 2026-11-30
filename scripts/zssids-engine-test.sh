#!/bin/bash
#
# Tests for scripts/zssids-engine.sh.
#
#   ./scripts/zssids-engine-test.sh          sandbox only: renders the drop-ins
#                                           for every feature combination into a
#                                           scratch directory and unit-tests the
#                                           failure paths with stubs. Touches no
#                                           service, no /etc/systemd/system and
#                                           not the box's redis features.
#   ./scripts/zssids-engine-test.sh --live   additionally exercises the live
#                                           paths (hold marker, rollback under
#                                           /etc/systemd/system, recovery). This
#                                           changes real state; it restores the
#                                           feature values and restarts whatever
#                                           was running when it finishes.
#
# Needs bash, jq and a FIREWALLA_HOME checkout.

: ${FIREWALLA_HOME:=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
export FIREWALLA_HOME
set -u
LIVE_CHECKS=false
[[ ${1:-} == --live ]] && LIVE_CHECKS=true

T=$(mktemp -d)
export SYSTEMD_DIR=$T/systemd
export ZSSIDS_BIN=$T/zssids
export ZSSIDS_RUN_DIR=$T/assets
export ZSSIDS_ENGINE_LOCK=$T/apply.lock
export ZSSIDS_ENGINE_TEST_MODE=true
export FW_EFFECTIVE_FEATURES=$T/features.json
# a stand-in for the asset: it answers --capabilities like a current zssids
printf '#!/bin/sh\ncase "$1" in --capabilities) echo shared-roles; echo ids-only;; *) echo "zssids test";; esac\n' > "$ZSSIDS_BIN"; chmod 755 "$ZSSIDS_BIN"
# the IDS role exists only where suricata can run (platform.sh
# suricata_role_supported); the sandbox stands in a binary for one that can
export SURICATA_BIN=$T/suricata
printf '#!/bin/sh\nexit 0\n' > "$SURICATA_BIN"; chmod 755 "$SURICATA_BIN"
mkdir -p "$SYSTEMD_DIR" "$ZSSIDS_RUN_DIR" "$T/bin"
# the sandbox decides the features through FW_EFFECTIVE_FEATURES, so redis must
# not answer: a stub on PATH keeps the box's own values out of the way
printf '#!/bin/sh\nexit 0\n' > "$T/bin/redis-cli"; chmod 755 "$T/bin/redis-cli"
printf '#!/bin/sh\nexec "$@"\n' > "$T/bin/sudo"; chmod 755 "$T/bin/sudo"
ENGINE=$FIREWALLA_HOME/scripts/zssids-engine.sh
SANDBOX=(env "PATH=$T/bin:$PATH")
pass=0; failn=0
ok()   { echo "  ok   $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL $1"; failn=$((failn+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# feature values for the sandbox: pcap_zeek_zssids, pcap_suricata_zssids, and the
# roles themselves (default on, as the checked-in config has them)
setf() {
  cat > "$FW_EFFECTIVE_FEATURES" <<JSON
{"pcap_zeek_zssids": $([[ $1 == 1 ]] && echo true || echo false),
 "pcap_suricata_zssids": $([[ $2 == 1 ]] && echo true || echo false),
 "pcap_zeek": $([[ ${3:-1} == 1 ]] && echo true || echo false),
 "pcap_suricata": $([[ ${4:-1} == 1 ]] && echo true || echo false)}
JSON
}

# --live only: the box's own feature values and service state, restored on exit
saved_zf=""; saved_zs=""; brofish_was=""; suricata_was=""
restore() { :; }
relive() { :; }
if $LIVE_CHECKS; then
  saved_zf=$(redis-cli hget sys:features pcap_zeek_zssids 2>/dev/null)
  saved_zs=$(redis-cli hget sys:features pcap_suricata_zssids 2>/dev/null)
  brofish_was=$(systemctl is-active brofish 2>/dev/null)
  suricata_was=$(systemctl is-active suricata 2>/dev/null)
  restore() {
    for k in pcap_zeek_zssids:"$saved_zf" pcap_suricata_zssids:"$saved_zs"; do
      n=${k%%:*}; v=${k#*:}
      if [[ -n $v ]]; then redis-cli hset sys:features "$n" "$v" >/dev/null; else redis-cli hdel sys:features "$n" >/dev/null; fi
    done
  }
  relive() {
    sudo -E env -u ZSSIDS_ENGINE_TEST_MODE -u SYSTEMD_DIR -u ZSSIDS_BIN -u FW_EFFECTIVE_FEATURES "$ENGINE" apply >/dev/null 2>&1 || true
    [[ $brofish_was == active ]] && [[ $(systemctl is-active brofish) != active ]] && sudo systemctl start brofish >/dev/null 2>&1
    [[ $suricata_was == active ]] && [[ $(systemctl is-active suricata) != active ]] && sudo systemctl start suricata >/dev/null 2>&1
    return 0
  }
fi
cleanup() {
  if $LIVE_CHECKS; then
    sudo chattr -i /etc/systemd/system/brofish.service.d 2>/dev/null
    sudo rm -f /dev/shm/zssids-engine.failed
    restore
    relive
  fi
  if $LIVE_CHECKS; then sudo rm -rf "$T"; else rm -rf "$T"; fi
}
trap cleanup EXIT

B=$SYSTEMD_DIR/brofish.service.d/zssids.conf
S=$SYSTEMD_DIR/suricata.service.d/zssids.conf

echo "== zssids/zssids"
setf 1 1; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null; rc=$?
check "apply returns 0" '[[ $rc -eq 0 ]]'
# the templates name the asset path; ZSSIDS_BIN here only stands in for its presence
ASSET=/home/pi/.firewalla/run/assets/zssids
# the brofish drop-in launches through the wrapper, the ids-only unit runs the
# binary directly
RUNNER=/home/pi/.firewalla/run/assets/zssids-run
IDS_RUNNER=/home/pi/.firewalla/run/assets/zssids-ids-run
LOCAL_RUNNER=$ZSSIDS_RUN_DIR/zssids-run
LOCAL_IDS_RUNNER=$ZSSIDS_RUN_DIR/zssids-ids-run
check "drop-ins are mode 0644" 'find "$B" -prune -perm 0644 | grep -q .'

check "one process serves both roles: brofish has no --no-suricata" '! grep "^ExecStart=$RUNNER " "$B" | grep -q -- "--no-suricata"'
check "the suricata unit is held off while brofish serves both" 'grep -q "^ConditionPathExists=" "$S"'

echo "== zssids/suricata"
setf 1 0; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null || bad "apply"
check "brofish drop-in carries --no-suricata" 'grep -q "^ExecStart=$RUNNER .*--no-suricata" "$B"'
check "no suricata drop-in" '[[ ! -e $S ]]'

echo "== zeek/zssids"
setf 0 1; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null || bad "apply"
check "no brofish drop-in" '[[ ! -e $B ]]'
check "suricata drop-in runs the ids launcher" 'grep -q "^ExecStart=$IDS_RUNNER " "$S"'

echo "== zeek/suricata"
setf 0 0; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null || bad "apply"
check "no drop-ins at all" '[[ ! -e $B && ! -e $S ]]'

echo "== binary missing with both features on"
setf 1 1; rm -f "$ZSSIDS_BIN"; out=$("${SANDBOX[@]}" "$ENGINE" apply 2>&1); rc=$?
check "apply returns 0 (stock engines)" '[[ $rc -eq 0 ]]'
check "reports the missing binary" '[[ "$out" == *"not present"* ]]'
check "no drop-ins at all" '[[ ! -e $B && ! -e $S ]]'
check "shell roles resolve to zeek/suricata" '[[ $(bash -c "source $FIREWALLA_HOME/platform/platform.sh; echo \$(get_flow_engine_zeek)/\$(get_flow_engine_suricata)") == zeek/suricata ]]'
# a stand-in for the asset: it answers --capabilities like a current zssids
printf '#!/bin/sh\ncase "$1" in --capabilities) echo shared-roles; echo ids-only;; *) echo "zssids test";; esac\n' > "$ZSSIDS_BIN"; chmod 755 "$ZSSIDS_BIN"

echo "== failed install returns nonzero and does not restart"
# SYSTEMD_DIR as a plain file: creating the drop-in directory fails even for root
setf 1 1; rm -rf "$SYSTEMD_DIR"; : > "$SYSTEMD_DIR"
out=$("${SANDBOX[@]}" "$ENGINE" apply 2>&1); rc=$?
check "apply returns nonzero" '[[ $rc -ne 0 ]]'
check "reports the failure" '[[ "$out" == *FAILED* ]]'
check "switch does not restart after a failed apply" '! "${SANDBOX[@]}" "$ENGINE" switch >/dev/null 2>&1'
rm -f "$SYSTEMD_DIR"; mkdir -p "$SYSTEMD_DIR"

if $LIVE_CHECKS; then
echo "== [live] a failed apply rolls back and leaves the stock engines running"
# both features on, brofish drop-in installable, suricata one not: apply must
# fail before stopping anything
setf 1 1; sudo rm -rf "$SYSTEMD_DIR"; mkdir -p "$SYSTEMD_DIR"
: > "$SYSTEMD_DIR/suricata.service.d"          # a file where the directory must go
zeek_before=$(pgrep -c -x "${BRO_PROC_NAME:-zeek}" || true)
out=$("${SANDBOX[@]}" "$ENGINE" apply 2>&1); rc=$?
check "apply returns nonzero" '[[ $rc -ne 0 ]]'
check "nothing was left half-written (the commit rolled back)" '[[ ! -e $B ]]'
check "zeek was not stopped" '[[ $(pgrep -c -x "${BRO_PROC_NAME:-zeek}" || true) == "$zeek_before" ]]'
check "no \"stopping zeek\" in the output" '[[ "$out" != *"stopping zeek"* ]]'
sudo rm -rf "$SYSTEMD_DIR/suricata.service.d"; sudo rm -rf "$SYSTEMD_DIR"; mkdir -p "$SYSTEMD_DIR"

echo "== pcap roles switched off"
# pcap_zeek off with both zssids features on: the suricata unit must run zssids
# ids-only, not be held off, or the box would have no IDS at all
setf 1 1; setf 1 1 0 1
"${SANDBOX[@]}" "$ENGINE" apply >/dev/null
check "suricata unit runs the ids launcher when pcap_zeek is off" 'grep -q "^ExecStart=$IDS_RUNNER " "$S"'
setf 1 1 1 1
"${SANDBOX[@]}" "$ENGINE" apply >/dev/null
check "the ids unit is used whatever the flow role" 'grep -q "^ExecStart=$IDS_RUNNER " "$S"'

echo "== restart starts a zssids-owned unit that is inactive"
# not run against the live units: check the code path instead
check "restart_zssids_services does not gate on is-active" '! grep -q "is-active -q brofish" "$ENGINE"'
check "restart_zssids_services resets a failed unit" 'grep -q "reset-failed brofish" "$ENGINE"'
check "restarts respect the pcap role features" 'grep -q "pcap_zeek_enabled" "$ENGINE" && grep -q "pcap_suricata_enabled" "$ENGINE"'

echo "== node reads the applied drop-ins, not the async feature table"
check "BroControl picks the cron template from the applied engine" 'grep -q "appliedZeekEngine" "$FIREWALLA_HOME/net2/BroControl.js"'
check "SuricataControl uses the applied engines" 'grep -q "appliedSuricataEngine" "$FIREWALLA_HOME/net2/SuricataControl.js"'
check "ZeekDPISensor uses the applied engine" 'grep -q "appliedZeekEngine" "$FIREWALLA_HOME/sensor/ZeekDPISensor.js"'

echo "== a failed apply leaves the hold marker (live mode)"
# live mode is needed for the marker, but the failure has to happen before any
# service is touched: an unwritable drop-in location does that
setf 1 1
sudo rm -f /dev/shm/zssids-engine.failed
sudo mkdir -p /etc/systemd/system/brofish.service.d
# the drop-in must actually need installing, or apply has nothing to fail at:
# remove it, then make the directory immutable so the install cannot succeed
sudo rm -f /etc/systemd/system/brofish.service.d/zssids.conf
sudo chattr +i /etc/systemd/system/brofish.service.d 2>/dev/null
if lsattr -d /etc/systemd/system/brofish.service.d 2>/dev/null | grep -q i; then
  # the live checks run against the box's real paths: the sandbox ZSSIDS_BIN
  # would make verify compare systemd's ExecStart with the scratch binary
  live_before=$(systemctl show brofish -p ExecStart --value)
  out=$(sudo -E env -u ZSSIDS_ENGINE_TEST_MODE -u SYSTEMD_DIR -u ZSSIDS_BIN -u FW_EFFECTIVE_FEATURES "$ENGINE" apply 2>&1); rc=$?
  check "live apply fails" '[[ $rc -ne 0 ]]'
  check "hold marker is left behind" '[[ -e /dev/shm/zssids-engine.failed ]]'
  check "restart refuses while held" '! sudo -E env -u ZSSIDS_ENGINE_TEST_MODE -u SYSTEMD_DIR -u ZSSIDS_BIN -u FW_EFFECTIVE_FEATURES "$ENGINE" restart >/dev/null 2>&1'
  check "brofish was not restarted" '[[ "$(systemctl show brofish -p ExecStart --value)" == "$live_before" ]]'
  sudo chattr -i /etc/systemd/system/brofish.service.d 2>/dev/null
  sudo -E env -u ZSSIDS_ENGINE_TEST_MODE -u SYSTEMD_DIR -u ZSSIDS_BIN -u FW_EFFECTIVE_FEATURES "$ENGINE" apply >/dev/null 2>&1
  check "a successful live apply clears the marker" '[[ ! -e /dev/shm/zssids-engine.failed ]]'
  check "the live drop-in is back" '[[ -f /etc/systemd/system/brofish.service.d/zssids.conf ]]'
else
  echo "  skip live marker checks (cannot make the drop-in dir immutable here)"
  sudo chattr -i /etc/systemd/system/brofish.service.d 2>/dev/null
fi

fi   # LIVE_CHECKS

echo "== switch reports a restart failure"
check "switch_roles tracks failures and returns them" 'sed -n "/^switch_roles()/,/^}/p" "$ENGINE" | grep -q "rc=1" && sed -n "/^switch_roles()/,/^}/p" "$ENGINE" | grep -q "return \$rc"'

echo "== the failed-apply hold is honoured everywhere"
check "BroControl refuses to start brofish while held" 'grep -q "applyHeld" "$FIREWALLA_HOME/net2/BroControl.js"'
check "SuricataControl refuses to start suricata while held" 'grep -q "applyHeld" "$FIREWALLA_HOME/net2/SuricataControl.js"'
check "zssids-engine restart refuses while held" 'grep -q "not starting the pcap services" "$ENGINE"'
check "apply sets the hold before touching anything" 'sed -n "/^apply()/,/^}/p" "$ENGINE" | grep -q "touch \"\$FAILED_MARKER\""'
check "a successful apply lifts the hold" 'grep -q "rm -f \"\$FAILED_MARKER\"" "$ENGINE"'

echo "== zeek is stopped even without zeekctl, and restart failures propagate"
check "the pkill is not gated on zeekctl" 'grep -q "pkill -x" "$ENGINE" && ! grep -qF -- "-x \$ZEEKCTL ]]; then" "$ENGINE" || grep -qF "stopping the zeek processes directly" "$ENGINE"'
check "restart records a failure and returns it" 'grep -q "rc=1" "$ENGINE" && grep -q "return \$rc" "$ENGINE"'

echo "== the pcap roles are respected"
check "the roles share one process only when both are zssids and both enabled" 'sed -n "/^shared_roles()/,/^}/p" "$ENGINE" | grep -q "pcap_zeek_enabled && pcap_suricata_enabled"'
check "the shared process is not told to skip the rules" 'sed -n "/One process for both roles/,/^    fi/p" "$ENGINE" | grep -qF "opts=\"\$block_opts\""'
check "the ids launcher takes suricata's interface list" 'grep -q "listen_interfaces.rc" "$FIREWALLA_HOME/scripts/zssids-ids-run"'
check "the ids launcher refuses an absent interface list" '! FIREWALLA_HIDDEN="$T/no-interfaces" ZSSIDS_BIN="$ZSSIDS_BIN" bash "$FIREWALLA_HOME/scripts/zssids-ids-run" >/dev/null 2>&1'
check "main-start guards the later zeekctl cron" 'grep -q "zssids-engine.failed" "$FIREWALLA_HOME/scripts/main-start"'
check "the apply lock needs no shared permissions (mkdir based)" 'grep -q "until mkdir \"\$LOCK\"" "$ENGINE"'
check "an abandoned uninitialized lock is removed" 'grep -q "abandoned uninitialized apply lock" "$ENGINE"'
check "production rejects redirected privileged paths" '! env -u ZSSIDS_ENGINE_TEST_MODE SYSTEMD_DIR="$T/redirected" "$ENGINE" status >/dev/null 2>&1'
check "test mode never elevates scratch-path operations" 'grep -q "sudo() { command" "$ENGINE"'
check "the watchdog checks both roles" 'grep -q "ROLES+=" "$FIREWALLA_HOME/scripts/zssids-ping.sh"'
check "any apply failure is retried" 'grep -q "this.applyFailed" "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js"'
check "ZssidsEnginePlugin also watches pcap_zeek / pcap_suricata" 'grep -q "FEATURE_PCAP_ZEEK," "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js" && grep -q "FEATURE_PCAP_SURICATA" "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js"'
check "the suricata watchdog is used whenever zssids owns the IDS" 'grep -q "appliedSuricataEngine() === .zssids." "$FIREWALLA_HOME/net2/SuricataControl.js"'
check "zssids-ping honours the hold" 'grep -q "held back, not checking" "$FIREWALLA_HOME/scripts/zssids-ping.sh"'
check "zssids-ping skips a role the box switched off" 'grep -q "pcap_zeek_enabled" "$FIREWALLA_HOME/scripts/zssids-ping.sh"'

echo "== an explicit false in a config file wins over a later default"
cfgdir=$T/hidden/config; mkdir -p "$cfgdir"
printf '{"userFeatures":{"pcap_zeek_zssids":false}}' > "$cfgdir/config.json"
roles=$(PATH=$T/bin:$PATH FIREWALLA_HIDDEN=$T/hidden FW_EFFECTIVE_FEATURES=/nonexistent bash -c "source \"$FIREWALLA_HOME/platform/platform.sh\"; ZSSIDS_BIN=$ZSSIDS_BIN; echo \$(get_flow_engine_zeek)")
check "user config false is honoured (not swallowed by // empty)" '[[ $roles == zeek ]]'
setf 1 1

echo "== the effective-features file written by node is read first"
printf '{"pcap_zeek_zssids":false,"pcap_suricata_zssids":false}' > "$T/eff.json"
roles=$(PATH=$T/bin:$PATH FW_EFFECTIVE_FEATURES=$T/eff.json bash -c "source \"$FIREWALLA_HOME/platform/platform.sh\"; ZSSIDS_BIN=$ZSSIDS_BIN; echo \$(get_flow_engine_zeek)/\$(get_flow_engine_suricata)")
check "effective-features file overrides the config files" '[[ $roles == zeek/suricata ]]'
setf 1 1

echo "== a release hidden feature wins during early boot"
mkdir -p "$T/hidden-release/config"
printf '{"hiddenFeatures":["pcap_zeek_zssids"],"userFeatures":{"pcap_zeek_zssids":true}}' > "$T/hidden-release/config/config.json"
cat > "$T/bin/redis-cli" <<'RC'
#!/bin/sh
echo 1
RC
chmod 755 "$T/bin/redis-cli"
roles=$(PATH=$T/bin:$PATH FIREWALLA_HIDDEN=$T/hidden-release FW_EFFECTIVE_FEATURES=/nonexistent bash -c "source \"$FIREWALLA_HOME/platform/platform.sh\"; branch=release_6_0; ZSSIDS_BIN=$ZSSIDS_BIN; echo \$(get_flow_engine_zeek)")
check "hiddenFeatures suppresses a stale runtime enable" '[[ $roles == zeek ]]'
printf '#!/bin/sh\nexit 0\n' > "$T/bin/redis-cli"; chmod 755 "$T/bin/redis-cli"
setf 1 1

echo "== behaviour: the drop-ins are staged and committed together"
# a wanted suricata template that cannot be installed must leave the brofish
# drop-in as it was, not half-updated
# both drop-ins have to be installed and the suricata one cannot be (a file
# sits where its directory belongs), so the brofish one must be rolled back
setf 1 1 1 1
rm -rf "$SYSTEMD_DIR"; mkdir -p "$SYSTEMD_DIR"
touch "$SYSTEMD_DIR/suricata.service.d"
out=$("${SANDBOX[@]}" "$ENGINE" apply 2>&1); rc=$?
check "apply fails" '[[ $rc -ne 0 ]]'
check "the failure is reported" '[[ "$out" == *FAILED* ]]'
check "the brofish drop-in was rolled back, not left half-installed" '[[ ! -e $B ]]'
rm -rf "$SYSTEMD_DIR"; mkdir -p "$SYSTEMD_DIR"
"${SANDBOX[@]}" "$ENGINE" apply >/dev/null
check "the next apply installs both cleanly" '[[ -f $B && -f $S ]]'

echo "== behaviour: apply rewrites a stale drop-in"
setf 1 1; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null
printf '[Service]\nExecStart=/bin/false\n' > "$B"
"${SANDBOX[@]}" "$ENGINE" apply >/dev/null
check "a hand-edited drop-in is corrected" 'grep -q "^ExecStart=$RUNNER " "$B"'
check "FireMain startup restarts when the applied state changed" 'grep -q "flow engine reconciled at startup" "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js"'

echo "== behaviour: readers never see a partial effective-features file"
eff=$T/eff-concurrent.json
printf '{"pcap_zeek_zssids":true,"pcap_suricata_zssids":true}' > "$eff"
( for i in $(seq 1 40); do
    printf '{"pcap_zeek_zssids":true,"pcap_suricata_zssids":true}' > "$eff.tmp"; mv -f "$eff.tmp" "$eff"
    printf '{"pcap_zeek_zssids":false,"pcap_suricata_zssids":false}' > "$eff.tmp"; mv -f "$eff.tmp" "$eff"
  done ) &
writer=$!
bad=0
for i in $(seq 1 25); do
  r=$(PATH=$T/bin:$PATH FW_EFFECTIVE_FEATURES=$eff bash -c "source \"$FIREWALLA_HOME/platform/platform.sh\"; ZSSIDS_BIN=$ZSSIDS_BIN; echo \$(get_flow_engine_zeek)")
  [[ $r == zssids || $r == zeek ]] || bad=$((bad+1))
done
wait $writer
check "every read answered a valid engine" '[[ $bad -eq 0 ]]'
check "node publishes the file atomically (temp + rename)" 'grep -q "renameSync" "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js"'

echo "== scratch mode never touches live services"
setf 1 1
out=$("${SANDBOX[@]}" "$ENGINE" apply 2>&1)
check "no service was stopped" '[[ "$out" != *stopping* ]]'
check "switch restarts nothing in scratch mode" '[[ -z "$("${SANDBOX[@]}" "$ENGINE" switch 2>&1 | grep -i restart)" ]]'

echo "== unit: shutdown failures are failures"
# source the functions and stub the world: a zeek that never dies, and a
# suricata whose stop fails, must both make stop_replaced_engines return 1
unit() { # stub-body expected-rc name
  local body=$1 want=$2 name=$3 rc
  rc=$(ZSSIDS_ENGINE_SOURCE_ONLY=1 bash -c "
    FIREWALLA_HOME=$FIREWALLA_HOME
    source \"$ENGINE\" >/dev/null 2>&1
    $body
    ZEEK_ENGINE=zssids; SURICATA_ENGINE=zssids; BRO_PROC_NAME=zeek; ZSSIDS_BIN=$ZSSIDS_BIN
    stop_replaced_engines >/dev/null 2>&1; echo \$?")
  [[ $rc == "$want" ]] && ok "$name" || bad "$name (rc=$rc want=$want)"
}
unit 'pgrep() { return 0; }; sudo() { return 0; }; systemctl() { return 1; }; sleep() { :; }; pcap_zeek_enabled() { return 0; }' 1 "an unkillable zeek fails the shutdown"
unit 'pgrep() { case "$*" in *Suricata-Main*) return 0;; esac; return 1; }; sudo() { return 0; }; sleep() { :; }; systemctl() { return 0; }; pcap_zeek_enabled() { return 0; }' 1 "a Suricata-Main that survives the kill fails the shutdown"
unit 'pgrep() { return 1; }; sudo() { return 0; }; systemctl() { return 1; }; pcap_zeek_enabled() { return 0; }' 0 "nothing to stop succeeds"

echo "== unit: the hold survives a failed shutdown"
stop_line=$(grep -n "if \$LIVE && ! stop_replaced_engines" "$ENGINE" | head -1 | cut -d: -f1)
lift_line=$(grep -n 'rm -f "\$FAILED_MARKER"' "$ENGINE" | tail -1 | cut -d: -f1)
check "apply lifts the hold only after stop_replaced_engines succeeds" '[[ -n $stop_line && -n $lift_line && $stop_line -lt $lift_line ]]'

echo "== unit: the live hold is mandatory"
check "apply aborts when the failed marker cannot be created" 'grep -q "if \$LIVE && ! sudo touch \"\$FAILED_MARKER\"" "$ENGINE"'
check "apply aborts when the reload marker cannot be created" 'grep -q "if \$LIVE && ! sudo touch \"\$RELOAD_PENDING\"" "$ENGINE"'
check "apply verifies that the failed marker was removed" 'grep -q "\[\[ -e \$FAILED_MARKER \]\]" "$ENGINE"'

echo "== unit: a failed feature publication aborts the apply"
check "publishFeatures throws instead of logging" 'grep -q "throw new Error(\`publishing the effective flow engine features failed" "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js"'

echo "== unit: verify accepts the wrapper for brofish"
check "verify checks for zssids-run under brofish" 'sed -n "/^verify()/,/^}/p" "$ENGINE" | grep -q "ZSSIDS_RUN"'

echo "== unit: zeek preparation and legacy cron"
check "the brofish drop-in launches through zssids-run" 'grep -q "^ExecStart=$RUNNER " "$FIREWALLA_HOME/etc/brofish-zssids.conf"'
check "zssids-run runs before_bro and after_bro" 'grep -q "before_bro ||" "$FIREWALLA_HOME/scripts/zssids-run" && grep -q "after_bro" "$FIREWALLA_HOME/scripts/zssids-run"'
check "the launcher copies are installed beside the asset" '[[ -x $LOCAL_RUNNER && -x $LOCAL_IDS_RUNNER ]]'
check "both drop-ins clear RemainAfterExit" 'grep -q "RemainAfterExit=false" "$FIREWALLA_HOME/etc/brofish-zssids.conf" && grep -q "RemainAfterExit=false" "$FIREWALLA_HOME/etc/suricata-zssids-ids.conf"'
check "the hourly zeekctl cron is removed while zssids owns the role" 'grep -q "cron.hourly/bro-cron" "$ENGINE"'
check "failure to remove the hourly zeekctl cron aborts apply" 'grep -q "fail .*removing /etc/cron.hourly/bro-cron" "$ENGINE"'
check "flow-check is skipped while the apply is held" 'grep -q "zssids-engine.failed || /home/pi/firewalla/scripts/flow-check.sh" "$FIREWALLA_HOME/etc/crontab.zssids"'
check "a backup that fails aborts before the destination is touched" 'sed -n "/commit_one()/,/^  }/p" "$ENGINE" | grep -q "cp -f \"\$dst\" \"\$backup/\$name\" 2>/dev/null; then"'
check "the feature listeners are registered before the initial apply" 'awk "/onFeature/{o=NR} /await this.apply\\(false\\)/{a=NR} END{exit !(o && a && o<a)}" "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js"'

echo "== unit: the two-process arrangement"
check "the IDS unit is restarted only when it runs a zssids of its own" 'sed -n "/^restart_zssids_services()/,/^}/p" "$ENGINE" | grep -q "pcap_suricata_enabled && ! shared_roles"'
check "a leftover suricata process is stopped regardless of ExecStart" 'sed -n "/^stop_replaced_engines()/,/^}/p" "$ENGINE" | grep -q "SURICATA_ENGINE == zssids ]] && suricata_running; then"'
check "each cron entry checks one role" 'grep -q "zssids-ping.sh brofish" "$FIREWALLA_HOME/etc/crontab.zssids" && grep -q "zssids-ping.sh suricata" "$FIREWALLA_HOME/etc/suricata/crontab.zssids-ids"'
check "the watchdog probes the IDS with suricata interfaces" 'grep -q "ids_status_args" "$FIREWALLA_HOME/scripts/zssids-ping.sh"'
check "the retry flag is owned by apply()" 'grep -q "this.applyFailed = true;" "$FIREWALLA_HOME/sensor/ZssidsEnginePlugin.js"'

check "the stock suricata daemon name is matched" 'grep -q "pkill -x Suricata-Main" "$ENGINE" && grep -q "pgrep -x Suricata-Main" "$ENGINE"'

echo "== unit: rollback safety and the hidden-feature kill switch"
check "the drop-ins point outside the git checkout" 'grep -q "^ExecStart=$RUNNER " "$FIREWALLA_HOME/etc/brofish-zssids.conf" && grep -q "^ExecStart=$IDS_RUNNER " "$FIREWALLA_HOME/etc/suricata-zssids-ids.conf"'
check "apply refreshes the launcher copies" 'sed -n "/^apply()/,/^}/p" "$ENGINE" | grep -q "ZSSIDS_RUN_DIR/\$l"'
check "the published effective state is read before redis" 'awk "/FW_EFFECTIVE_FEATURES/{e=NR} /redis-cli hget sys:features/{r=NR} END{exit !(e && r && e<r)}" "$FIREWALLA_HOME/platform/platform.sh"'
check "main-start invalidates the previous FireMain snapshot before apply" 'awk "/rm -f .*FW_EFFECTIVE_FEATURES/{r=NR} /zssids-engine.sh apply/{a=NR} END{exit !(r && a && r<a)}" "$FIREWALLA_HOME/scripts/main-start"'

echo "== behaviour: a hidden feature beats a stale redis override"
printf '{"pcap_zeek_zssids":false,"pcap_suricata_zssids":false,"pcap_zeek":true,"pcap_suricata":true}' > "$T/hidden.json"
cat > "$T/bin/redis-cli" <<'RC'
#!/bin/sh
# pretend the runtime override still says the feature is on
case "$*" in *pcap_zeek_zssids*) echo 1 ;; esac
exit 0
RC
chmod 755 "$T/bin/redis-cli"
roles=$(PATH=$T/bin:$PATH FW_EFFECTIVE_FEATURES=$T/hidden.json bash -c "source \"$FIREWALLA_HOME/platform/platform.sh\"; ZSSIDS_BIN=$ZSSIDS_BIN; echo \$(get_flow_engine_zeek)")
check "the effective state wins over the redis override" '[[ $roles == zeek ]]'
printf '#!/bin/sh\nexit 0\n' > "$T/bin/redis-cli"; chmod 755 "$T/bin/redis-cli"
setf 1 1

echo "== unit: rollback hands the roles back, ordering, lock ownership"
check "zssids-run queues a fresh stock-engine transaction" 'grep -q "systemctl --no-block restart" "$FIREWALLA_HOME/scripts/zssids-run" && ! grep -q "exec .*scripts/bro-run" "$FIREWALLA_HOME/scripts/zssids-run"'
check "zssids-ids-run queues a fresh stock-engine transaction" 'grep -q "systemctl --no-block restart" "$FIREWALLA_HOME/scripts/zssids-ids-run" && ! grep -q "exec .*scripts/suricata-run" "$FIREWALLA_HOME/scripts/zssids-ids-run"'
check "mandatory preparation failures abort startup" 'grep -q "before_bro failed" "$FIREWALLA_HOME/scripts/zssids-run" && grep -q "failed to apply" "$FIREWALLA_HOME/scripts/zssids-run"'
check "preparation runs in ExecStartPre, after_bro in ExecStartPost" 'grep -q "^ExecStartPre=$RUNNER --prepare" "$FIREWALLA_HOME/etc/brofish-zssids.conf" && grep -q "^ExecStartPost=$RUNNER --after-bro" "$FIREWALLA_HOME/etc/brofish-zssids.conf"'
check "the lock records its owner and only a dead owner is stale" 'grep -q "LOCK/pid" "$ENGINE" && grep -q "kill -0" "$ENGINE"'
check "a cross-user owner is recognized through procfs" 'grep -q "pid_alive" "$ENGINE" && grep -q "/proc/" "$ENGINE"'

echo "== behaviour: a live lock owner is not stolen from"
setf 1 1
mkdir -p "$T/lock.d"
ZSSIDS_ENGINE_LOCK=$T/lock.d "${SANDBOX[@]}" ZSSIDS_ENGINE_LOCK=$T/lock.d "$ENGINE" apply >/dev/null 2>&1 & initializing=$!
sleep 1
check "an initializing owner keeps its empty lock" 'kill -0 $initializing 2>/dev/null && [[ -d $T/lock.d ]]'
rmdir "$T/lock.d"
wait $initializing; initializing_rc=$?
check "apply proceeds after the initializing lock is released" '[[ $initializing_rc -eq 0 ]]'
check "an abandoned cross-user lock uses atomic privileged removal" 'grep -q "sudo rmdir" "$ENGINE" && grep -q "an uninitialized apply still holds" "$ENGINE"'

mkdir -p "$T/lock.d"; sleep 600 & sleeper=$!
echo $sleeper > "$T/lock.d/pid"
rc=0
ZSSIDS_ENGINE_LOCK=$T/lock.d timeout 20 "${SANDBOX[@]}" ZSSIDS_ENGINE_LOCK=$T/lock.d "$ENGINE" apply >/dev/null 2>&1 || rc=$?
check "a live owner keeps the lock" '[[ $rc -ne 0 ]] && [[ -d $T/lock.d ]]'
kill $sleeper 2>/dev/null; wait $sleeper 2>/dev/null
ZSSIDS_ENGINE_LOCK=$T/lock.d "${SANDBOX[@]}" ZSSIDS_ENGINE_LOCK=$T/lock.d "$ENGINE" apply >/dev/null 2>&1
check "a dead owner's lock is taken over" '[[ ! -d $T/lock.d ]]'
rm -rf "$T/lock.d"

echo "== unit: one process only with a zssids that supports it"
check "shared mode asks the binary for the capability" 'sed -n "/^shared_roles()/,/^}/p" "$ENGINE" | grep -q "zssids_supports_shared_roles"'
check "the capability is read from the binary, not assumed" 'sed -n "/^zssids_supports_shared_roles()/,/^}/p" "$ENGINE" | grep -q -- "--capabilities"'
check "an IDS-only service is stopped when folding into one" 'sed -n "/^stop_replaced_engines()/,/^}/p" "$ENGINE" | grep -q "one process serves both roles now"'
check "SuricataControl imports what its cron condition uses" 'grep -q "fc = require" "$FIREWALLA_HOME/net2/SuricataControl.js" && grep -q "Constants = require" "$FIREWALLA_HOME/net2/SuricataControl.js"'

echo "== behaviour: a zssids without the capability keeps the two services apart"
cat > "$T/zssids" <<'OLD'
#!/bin/sh
# an older zssids: no --capabilities
exit 1
OLD
chmod 755 "$T/zssids"
setf 1 1
"${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1
check "the IDS keeps its own unit" 'grep -q "^ExecStart=$IDS_RUNNER " "$S"'
check "brofish is told not to evaluate the rules" 'grep -q "^ExecStart=$RUNNER .*--no-suricata" "$B"'
printf '#!/bin/sh\ncase "$1" in --capabilities) echo shared-roles; echo ids-only;; *) echo "zssids test";; esac\n' > "$T/zssids"; chmod 755 "$T/zssids"
"${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1
check "a capable zssids folds them into one" 'grep -q "^ConditionPathExists=" "$S" && ! grep "^ExecStart=$RUNNER " "$B" | grep -q -- "--no-suricata"'

echo "== behaviour: a zssids that can block from the capture is given the block set"
printf '#!/bin/sh\ncase "$1" in --capabilities) echo shared-roles; echo ids-only; echo capture-block;; *) echo "zssids test";; esac\n' > "$T/zssids"; chmod 755 "$T/zssids"
setf 1 1; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1
check "the process serving both roles blocks from the capture" 'grep "^ExecStart=$RUNNER " "$B" | grep -q -- "--block-set zssids_block_set"'
setf 0 1; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1
check "the ids-only unit blocks from the capture" 'grep "^ExecStart=$IDS_RUNNER " "$S" | grep -q -- "--block-set zssids_block_set"'
check "the block timeout is passed, not left to the binary" 'grep "^ExecStart=$IDS_RUNNER " "$S" | grep -q -- "--block-timeout 3600"'
setf 1 0; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1
check "brofish without the IDS role does not block" '! grep "^ExecStart=$RUNNER " "$B" | grep -q -- "--block-set"'
printf '#!/bin/sh\ncase "$1" in --capabilities) echo shared-roles; echo ids-only;; *) echo "zssids test";; esac\n' > "$T/zssids"; chmod 755 "$T/zssids"
setf 0 1; "${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1
check "a zssids without capture-block is not given the option" '! grep "^ExecStart=$IDS_RUNNER " "$S" | grep -q -- "--block-set"'
check "the ids-only unit keeps no placeholder" '! grep -q "@ZSSIDS_OPTS@" "$S"'

echo "== behaviour: an in-place upgrade from the pre-rename engine"
# what a box running the engine as fleet carries: both drop-ins (the suricata
# one in its held-off form), the launchers and asset, and crontab links to the
# old templates
legacy_state() {
  mkdir -p "$SYSTEMD_DIR/brofish.service.d" "$SYSTEMD_DIR/suricata.service.d" "$T/hidden/config"
  printf '[Service]\nExecStart=\nExecStart=/home/pi/.firewalla/run/assets/fleet-run --zeekctl-compat\n' > "$SYSTEMD_DIR/brofish.service.d/fleet.conf"
  printf '[Unit]\nConditionPathExists=/nonexistent/fleet-serves-both-roles\n' > "$SYSTEMD_DIR/suricata.service.d/fleet.conf"
  for f in fleet-run fleet-ids-run fleet; do printf '#!/bin/sh\n' > "$ZSSIDS_RUN_DIR/$f"; chmod 755 "$ZSSIDS_RUN_DIR/$f"; done
  ln -sfn "$FIREWALLA_HOME/etc/crontab.fleet" "$T/hidden/config/zeek_crontab"
  ln -sfn "$FIREWALLA_HOME/etc/suricata/crontab.fleet-ids" "$T/hidden/config/suricata_crontab"
}
LB=$SYSTEMD_DIR/brofish.service.d/fleet.conf
LS=$SYSTEMD_DIR/suricata.service.d/fleet.conf
legacy_state
setf 0 1 0 1
FIREWALLA_HIDDEN=$T/hidden "${SANDBOX[@]}" FIREWALLA_HIDDEN=$T/hidden "$ENGINE" apply >/dev/null 2>&1; rc=$?
check "apply succeeds over the pre-rename state" '[[ $rc -eq 0 ]]'
check "both pre-rename drop-ins are gone" '[[ ! -e $LB && ! -e $LS ]]'
check "the IDS-only unit is not held off by the old condition" '[[ -f $S ]] && ! grep -rq "fleet-serves-both-roles" "$SYSTEMD_DIR"'
check "the pre-rename launchers and asset are gone" '[[ ! -e $ZSSIDS_RUN_DIR/fleet-run && ! -e $ZSSIDS_RUN_DIR/fleet-ids-run && ! -e $ZSSIDS_RUN_DIR/fleet ]]'
check "the current launchers stay" '[[ -x $LOCAL_RUNNER && -x $LOCAL_IDS_RUNNER ]]'
check "a disabled zeek role gets no watchdog link" '[[ ! -e $T/hidden/config/zeek_crontab && ! -L $T/hidden/config/zeek_crontab ]]'
check "suricata_crontab moves to the ids-only watchdog" '[[ $(readlink "$T/hidden/config/suricata_crontab") == "$FIREWALLA_HOME/etc/suricata/crontab.zssids-ids" ]]'
legacy_state
setf 1 1
FIREWALLA_HIDDEN=$T/hidden "${SANDBOX[@]}" FIREWALLA_HIDDEN=$T/hidden "$ENGINE" apply >/dev/null 2>&1; rc=$?
check "one process for both roles: pre-rename drop-ins gone" '[[ $rc -eq 0 && ! -e $LB && ! -e $LS && -f $B && -f $S ]]'
check "zeek_crontab moves to the zssids watchdog" '[[ $(readlink "$T/hidden/config/zeek_crontab") == "$FIREWALLA_HOME/etc/crontab.zssids" ]]'
check "suricata_crontab goes back to stock when brofish serves the IDS" '[[ $(readlink "$T/hidden/config/suricata_crontab") == "$FIREWALLA_HOME/etc/suricata/crontab" ]]'
legacy_state
setf 0 0
FIREWALLA_HIDDEN=$T/hidden "${SANDBOX[@]}" FIREWALLA_HIDDEN=$T/hidden "$ENGINE" apply >/dev/null 2>&1; rc=$?
check "stock engines: pre-rename drop-ins gone too" '[[ $rc -eq 0 && ! -e $LB && ! -e $LS && ! -e $B && ! -e $S ]]'
check "stock engines with the roles on: zeek_crontab back to the zeek watchdog" '[[ $(readlink "$T/hidden/config/zeek_crontab") == "$FIREWALLA_HOME/etc/crontab.zeek" ]]'
# a crontab link that is not the old template is left to its controller
ln -sfn "$FIREWALLA_HOME/etc/crontab.zeek" "$T/hidden/config/zeek_crontab"
FIREWALLA_HIDDEN=$T/hidden "${SANDBOX[@]}" FIREWALLA_HIDDEN=$T/hidden "$ENGINE" apply >/dev/null 2>&1
check "a sandbox apply against the canonical hidden dir touches nothing" 'sed -n "/^retire_legacy_leftovers()/,/^}/p" "$ENGINE" | grep -q "LIVE || \$sandbox_ok || return 0"'
check "a current crontab link is left alone" '[[ $(readlink "$T/hidden/config/zeek_crontab") == "$FIREWALLA_HOME/etc/crontab.zeek" ]]'
check "a leftover pre-rename process is stopped with its unit" 'sed -n "/^stop_replaced_engines()/,/^}/p" "$ENGINE" | grep -q "pre-rename name" && grep -q "LEGACY_PROC=fleet" "$ENGINE"'
check "verify refuses a surviving pre-rename drop-in" 'sed -n "/^verify()/,/^}/p" "$ENGINE" | grep -q "LEGACY_BROFISH_DROPIN"'
rm -rf "$T/hidden"

echo "== behaviour: two applies do not interleave"
setf 1 1
( "${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1 ) &
p1=$!
( "${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1 ) &
p2=$!
wait $p1; r1=$?; wait $p2; r2=$?
check "both concurrent applies ended cleanly" '[[ $r1 -eq 0 && $r2 -eq 0 ]]'
check "the drop-ins are consistent afterwards" 'grep -q "^ExecStart=$RUNNER " "$B" && [[ -f $S ]]'

echo "== a platform without the IDS role keeps suricata stock"
setf 1 1
mkdir -p "$(dirname "$S")"; echo "stale" > "$S"
# no suricata binary, and a kernel no platform takes the suricata asset on
# (gold does on 6.5.0-25-generic): only uname -r is answered, the rest passes
mkdir -p "$T/noids"
printf '#!/bin/sh\n[ "$1" = -r ] && { echo 0.0.0-zssids-test; exit 0; }\nexec %s "$@"\n' "$(command -v uname)" > "$T/noids/uname"
chmod 755 "$T/noids/uname"
NOIDS=(env "PATH=$T/noids:$T/bin:$PATH" SURICATA_BIN=$T/no-suricata)
"${NOIDS[@]}" "$ENGINE" apply >/dev/null 2>&1; rc=$?
check "apply succeeds" '[[ $rc -eq 0 ]]'
check "the ids drop-in is removed, so zssids-ids-run cannot restart in a loop" '[[ ! -e $S ]]'
check "the flow role still goes to zssids, on its own" 'grep "^ExecStart=$RUNNER " "$B" | grep -q -- "--no-suricata"'
check "status says why" '"${NOIDS[@]}" "$ENGINE" status 2>&1 | grep -q "no IDS role"'
check "the gold override mirrors GoldPlatform.isSuricataFromAssetsSupported" 'grep -q "6.5.0-25-generic" "$FIREWALLA_HOME/platform/gold/platform.sh" && grep -q "6.5.0-25-generic" "$FIREWALLA_HOME/platform/gold/GoldPlatform.js"'
"${SANDBOX[@]}" "$ENGINE" apply >/dev/null 2>&1

echo "== a restart during an apply is retried once it is over, not dropped"
check "both pcap plugins defer while an apply runs" 'grep -q "if (this.deferWhileApplying())" "$FIREWALLA_HOME/sensor/PcapZeekPlugin.js" && grep -q "if (this.deferWhileApplying())" "$FIREWALLA_HOME/sensor/PcapSuricataPlugin.js"'
check "the wait runs in the background, never inside restart()" '! grep -q "await FlowEngine.waitForApply" "$FIREWALLA_HOME/sensor/PcapPlugin.js" "$FIREWALLA_HOME/net2/BroControl.js" "$FIREWALLA_HOME/net2/SuricataControl.js" && grep -q "retryRestart(() => FlowEngine.waitForApply()" "$FIREWALLA_HOME/sensor/PcapPlugin.js"'
check "the retry is skipped for a role switched off meanwhile" 'grep -q "this.enabled !== false && Config.isFeatureOn(this.getFeatureName())" "$FIREWALLA_HOME/sensor/PcapPlugin.js" && grep -q "if (!this.roleOn())" "$FIREWALLA_HOME/sensor/PcapPlugin.js"'
check "a queued restart for a role switched off does nothing" 'all=1; for p in PcapZeekPlugin PcapSuricataPlugin; do awk "/async restart\\(\\) \\{/{r=1; next} r&&/if \\(!this.roleOn\\(\\)\\)/{ok=1} r&&/^  }/{exit} END{exit !ok}" "$FIREWALLA_HOME/sensor/$p.js" || all=0; done; [[ $all -eq 1 ]]'
check "an inner deferral or abort stops suricata before its rule watchers too" 'grep -A1 "const result = await this._restart();" "$FIREWALLA_HOME/sensor/PcapSuricataPlugin.js" | grep -q "if (result === false)" && awk "/async _restart\\(\\) \\{/{r=1} r&&/roleOn|deferWhileApplying/{getline; if (\$0 ~ /return false;/) n++; if (n == 2) exit} END{exit !(n == 2)}" "$FIREWALLA_HOME/sensor/PcapSuricataPlugin.js"'
check "suricata defers before its rule watchers are set up" 'awk "/async restart\\(\\) \\{/{r=1} r&&/deferWhileApplying/&&!d{d=NR} r&&/watchRulesDir/&&!w{w=NR} END{exit !(d && w && d<w)}" "$FIREWALLA_HOME/sensor/PcapSuricataPlugin.js"'
if command -v node >/dev/null 2>&1; then
  echo "== behaviour: a restart refused by an apply that began during preparation is retried"
  cat > "$T/defer.js" <<'NODE'
// Runs the real PcapZeekPlugin.restart / PcapSuricataPlugin._restart with their
// dependencies stubbed: the controller refuses because an apply began while
// the plugin was preparing, and the plugin must retry once the apply is over.
const Module = require('module');
const home = process.env.FIREWALLA_HOME;
const builtin = new Set(Module.builtinModules);
const orig = Module._load;
const FE = { held: false, running: false, waits: 0, release: null,
  applyHeld() { return this.held; }, applyRunning() { return this.running; },
  waitForApply() { this.waits++; return new Promise((r) => { this.release = () => { FE.held = FE.running = false; r(true); }; }); } };
function control(name) {
  return { name, crons: 0, restarts: 0, refuseWith: null,
    async restart() { this.restarts++; if (this.refuseWith) { this.refuseWith(); return false; } },
    async addCronJobs() { this.crons++; }, async removeCronJobs() {}, async stop() {},
    async writeClusterConfig() {}, async writeNetworksConfig() {}, async cleanupRuntimeConfig() {},
    async writeSuricataYAML() {}, async prepareAssets() {}, async getRuleFiles() { return ['x.rules']; },
    async tryUpdateSuricataBinary() {}, watchRulesDir() {} };
}
const bro = control('bro'), suri = control('suri');
let featureOn = true;
const inert = () => new Proxy(function () {}, { get: (t, k) => k === 'then' ? undefined : inert(), apply: () => inert(), construct: () => inert() });
Module._load = function (req, parent) {
  if (req === 'fs' && parent && /Pcap(Suricata|Zeek)Plugin\.js$/.test(parent.filename))
    return Object.assign({}, require('fs'), { writeFileAsync: async () => {} });
  if (builtin.has(req)) return orig.apply(this, arguments);
  if (/Pcap(Zeek|Suricata)?Plugin\.js$/.test(req)) return orig.apply(this, arguments);
  if (req.endsWith('FlowEngine.js')) return FE;
  if (req.endsWith('Firewalla.js')) return { getRuntimeInfoFolder: () => '/nonexistent', getFirewallaHome: () => home, getUserConfigFolder: () => '/nonexistent' };
  if (req.endsWith('BroControl.js')) return bro;
  if (req.endsWith('SuricataControl.js')) return suri;
  if (req.endsWith('Sensor.js')) return { Sensor: class { constructor(c) { this.config = c; } } };
  if (req.endsWith('config.js')) return { isFeatureOn: () => featureOn, onFeature() {}, getConfig: async () => ({}) };
  if (req.endsWith('logger.js')) return () => ({ info() {}, warn() {}, error() {}, debug() {} });
  if (req.endsWith('scheduler.js')) return orig.apply(this, arguments);
  if (req === 'lodash') return { isEqual: (a, b) => JSON.stringify(a) === JSON.stringify(b), isArray: Array.isArray, isEmpty: (x) => x == null || (typeof x === 'object' ? Object.keys(x).length === 0 : String(x).length === 0) };
  if (req === 'bluebird') return Object.assign(function () {}, { promisify: () => async () => {}, promisifyAll() {} });
  return inert();
};
const Zeek = require(`${home}/sensor/PcapZeekPlugin.js`);
const Suri = require(`${home}/sensor/PcapSuricataPlugin.js`);
const tick = () => new Promise((r) => setTimeout(r, 20));
let failed = 0;
const ok = (c, m) => { console.log(`  ${c ? 'ok  ' : 'FAIL'} ${m}`); if (!c) failed++; };
function plugin(Cls) {
  const p = new Cls({}); p.enabled = true; p.jobs = 0; p.restartJob = { exec: async () => { p.jobs++; } };
  p.calculateZeekOptions = async () => ({}); p.calculateLocalNetworks = () => ({});
  p.generateSuricataYAML = async () => ({}); p.calculateListenInterfaces = async () => ({});
  return p;
}
(async () => {
  for (const [Cls, ctl, run] of [[Zeek, bro, (p) => p.restart()], [Suri, suri, (p) => p._restart()]]) {
    const n = Cls.name;
    // the apply begins while the plugin prepares: the controller refuses
    FE.held = FE.running = false; FE.waits = 0; ctl.crons = 0;
    ctl.refuseWith = () => { FE.held = FE.running = true; };
    const p = plugin(Cls);
    await run(p);
    ok(ctl.crons === 0 && FE.waits === 1, `${n}: refused by an apply begun during preparation, a retry is scheduled, no watchdog yet`);
    ctl.refuseWith = null; FE.release(); await tick();
    ok(p.jobs === 1, `${n}: restarted once the apply is over`);
    // the apply finishes between the refusal and the plugin's continuation
    FE.waits = 0; ctl.crons = 0; ctl.refuseWith = () => { FE.held = FE.running = false; };
    const q = plugin(Cls);
    await run(q); await tick();
    ok(q.jobs === 1 && ctl.crons === 0, `${n}: an apply over by the time the refusal is seen: restarted now`);
    // a failed apply (marker, no live lock): refused as before, no retry
    FE.waits = 0; ctl.crons = 0; ctl.refuseWith = () => { FE.held = true; FE.running = false; };
    await run(plugin(Cls));
    ok(FE.waits === 0 && ctl.crons === 1 && !p.retryAfterApply, `${n}: a failed apply is not retried, as before`);
    // the feature went off while the listener is not hooked yet: a queued
    // restart must not start the role
    FE.held = FE.running = false; ctl.refuseWith = null; ctl.restarts = 0; featureOn = false;
    await run(plugin(Cls));
    ok(ctl.restarts === 0, `${n}: a queued restart after the feature went off does not start the role`);
    featureOn = true;
    // the real scheduler: the first restart runs through the job, the refusal
    // comes after the apply ended, so a retry now is queued into that same
    // job; the feature goes off during the job's delay and the queued restart
    // must not start the role
    {
      const { UpdateJob } = require(`${home}/util/scheduler.js`);
      FE.held = FE.running = false; ctl.restarts = 0;
      ctl.refuseWith = () => { FE.held = FE.running = false; ctl.refuseWith = null; };
      const s = plugin(Cls);
      s.restartJob = new UpdateJob(n === 'PcapSuricataPlugin' ? s._restart.bind(s) : s.restart.bind(s), 100);
      const first = s.restartJob.exec();
      setTimeout(() => { featureOn = false; }, 150);
      await first; await tick();
      ok(ctl.restarts === 1, `${n}: with the real scheduler, a retry queued behind the first restart is dropped once the feature is off`);
      featureOn = true;
    }
    // no apply at all: an ordinary restart
    FE.held = FE.running = false; ctl.refuseWith = null; ctl.crons = 0;
    await run(plugin(Cls));
    ok(ctl.crons === 1 && FE.waits === 0, `${n}: an ordinary restart is unchanged`);
  }
  process.exit(failed ? 1 : 0);
})();
NODE
  out=$(cd "$FIREWALLA_HOME" && FIREWALLA_HOME="$FIREWALLA_HOME" node "$T/defer.js" 2>&1); rc=$?
  echo "$out" | sed 's/^/  /'
  check "the plugins retry a restart refused by an apply begun during preparation" '[[ $rc -eq 0 ]] && ! grep -q FAIL <<< "$out"'
else
  echo "== (node not installed: skipping the plugin restart behaviour checks)"
fi

lock=$(sed -n 's/^LOCK=${ZSSIDS_ENGINE_LOCK:-\(.*\)}$/\1/p' "$ENGINE")
check "node looks for the lock the script takes" '[[ -n $lock ]] && grep -qF "$lock" "$FIREWALLA_HOME/net2/FlowEngine.js"'

echo "$pass passed, $failn failed"
[[ $failn -eq 0 ]]
