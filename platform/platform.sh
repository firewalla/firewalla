#!/bin/bash

FW_PLATFORM_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null && pwd )"

UNAME=$(uname -m)

# by default no
MANAGED_BY_FIREBOOT=no
NTP_SVC="ntp"
export FIREWALLA_PLATFORM=unknown
TCP_BBR=no
FW_PROBABILITY="0.9"
FW_SCHEDULE_BRO=true
IFB_SUPPORTED=no
MANAGED_BY_FIREROUTER=no
REDIS_MAXMEMORY=300mb
RAMFS_ROOT_PARTITION=no
XT_TLS_SUPPORTED=no
XT_UDP_TLS_SUPPORTED=yes
MAX_OLD_SPACE_SIZE=256
HAVE_FWAPC=no
HAVE_FWDAP=no
WAN_INPUT_DROP_RATE_LIMIT=10

hook_server_route_up() {
  echo nothing > /dev/null
}

function hook_after_vpn_confgen {
  # by default do nothing
  OVPN_CFG="$1"
  echo nothing > /dev/null
}

function restart_bluetooth_service() {
  return
}

# installs etc/rsyslog.d/<name> and restarts rsyslog, only when /etc/rsyslog.d does not have it already
function install_rsyslog_conf {
  local src="${FIREWALLA_HOME:-/home/pi/firewalla}/etc/rsyslog.d/$1"
  if [[ ! -f $src ]]; then
    echo "[$(date +'%Y-%m-%dT%H:%M:%S%z')]: $src not found, skip" >&2
    return
  fi
  cmp -s "$src" "/etc/rsyslog.d/$1" && return
  sudo cp "$src" /etc/rsyslog.d/
  sudo systemctl restart rsyslog
}

# distribution codename ("jammy") and major version ("22") read from /etc/os-release, or from
# the vendor file /usr/lib/os-release when that is missing, the same values as "lsb_release -cs"
# and "lsb_release -rs | cut -d. -f1" without starting python
function get_os_codename {
  ( . /etc/os-release || . /usr/lib/os-release; echo "$VERSION_CODENAME" ) 2>/dev/null
}

function get_os_major_version {
  ( . /etc/os-release || . /usr/lib/os-release; echo "${VERSION_ID%%.*}" ) 2>/dev/null
}

function get_release_type {
  NODE=$(get_node_bin_path)
  (
    cd /home/pi/firewalla
    $NODE -e 'const firewalla = require("./net2/Firewalla.js"); console.log(firewalla.getReleaseType()); process.exit()'
  )
}

function get_assets_prefix {
  RELEASE_TYPE=$(get_release_type)
  if [ "$RELEASE_TYPE" = "dev" -o "$RELEASE_TYPE" = "unknown" ]; then 
    echo "https://fireupgrade.s3.us-west-2.amazonaws.com/dev"
  elif [ "$RELEASE_TYPE" = "alpha" ]; then
    echo "https://fireupgrade.s3.us-west-2.amazonaws.com/alpha"
  else
    echo "https://fireupgrade.s3.us-west-2.amazonaws.com"
  fi
}

function get_cloud_endpoint {
  RELEASE_TYPE=$(get_release_type)
  if [ "$RELEASE_TYPE" = "dev" -o "$RELEASE_TYPE" = "unknown" ]; then
    echo "https://ota.firewalla.com/dev"
  else
    echo "https://ota.firewalla.com"
  fi
}

NODE_UPGRADE_VERSION=v24.22.1
: ${NODE_VERSIONS_DIR:=/home/pi/.node_versions}
# one name for the upgraded Node, so an update overwrites the previous version; firerouter bin/node uses the same path
NODE_UPGRADE_BIN=$NODE_VERSIONS_DIR/current/bin/node

# Upgraded Node, installed by scripts/install_node.sh from assets and shared with firerouter.
# Falls back to $1 (the platform default) when not installed, when config/.node_legacy is empty or
# holds the installed version (written by hand for now, the crash guard in start_service.sh is disabled),
# or when NODE_UPGRADE_OFF is set (test/setup.sh)
function node_bin_or_default {
  local latch=${FIREWALLA_HIDDEN:-/home/pi/.firewalla}/config/.node_legacy
  local l=$(head -n1 "$latch" 2>/dev/null)   # local masks the failure, so set -e callers don't exit
  if [[ -z $NODE_UPGRADE_OFF && -x $NODE_UPGRADE_BIN ]] && ! [[ -e $latch && ( -z $l || $l == $("$NODE_UPGRADE_BIN" -v 2>/dev/null) ) ]]; then
    echo $NODE_UPGRADE_BIN
  else
    echo $1
  fi
}

function get_node_bin_path {
  if [[ -e /home/pi/.nvm/versions/node/v12.18.3/bin/node ]] && fgrep -qi navy /etc/firewalla-release; then
    echo "/home/pi/.nvm/versions/node/v12.18.3/bin/node"
  elif [[ -e /home/pi/.nvm/versions/node/v8.7.0/bin/node ]]; then
    echo "/home/pi/.nvm/versions/node/v8.7.0/bin/node"
  elif [[ -e /home/pi/.nvm/versions/node/v12.14.0/bin/node && $(uname -m) == "x86_64" ]]; then
    echo "/home/pi/.nvm/versions/node/v12.14.0/bin/node"
  elif [[ -d ~/.nvm ]]; then
    . ~/.nvm/nvm.sh &> /dev/null
    echo $(nvm which current)
  else
    # Use system one
    echo $(which node)
  fi
}

function get_zeek_log_dir {
  echo "/log/blog/"
}

# Flow engines: which program handles each pcap role, decided by two features
#   pcap_zeek_zssids      zssids runs as brofish.service instead of zeek
#   pcap_suricata_zssids  zssids evaluates the suricata rule set instead of suricata
# Same sources as net2/config.js: the runtime value in redis sys:features (set
# by the app / enableDynamicFeature), else the zssids:config cloud override,
# else the platform's files/config.json
# userFeatures, else net2/config.json, else off. See scripts/zssids-engine.sh.
# net2/config.js merges cloud, MSP and version configuration too, which no
# shell can reproduce; ZssidsEnginePlugin writes the effective values of the
# features below here whenever they change, and this file is consulted right
# after the runtime overrides in sys:features
FW_EFFECTIVE_FEATURES=${FW_EFFECTIVE_FEATURES:-/dev/shm/zssids-engine.features}

function _fw_feature_on {
  local name=$1 v
  # What net2/config.js decided, first: it merges cloud, MSP and version
  # configuration and drops anything in hiddenFeatures, so a feature hidden by
  # a release while sys:features still says 1 must resolve to off here too.
  if [[ -r $FW_EFFECTIVE_FEATURES ]]; then
    v=$(jq -r --arg n "$name" 'if has($n) then (.[$n] | tostring) else empty end' "$FW_EFFECTIVE_FEATURES" 2>/dev/null)
    case "$v" in
      true) return 0 ;;
      false) return 1 ;;
    esac
  fi
  # At early boot main-start intentionally discards the snapshot from the
  # previous FireMain. Honour the current release's kill switches before a
  # stale runtime override in Redis can select an unsupported engine.
  if [[ ${branch:-} == release_* || ${branch:-} == beta_* ]]; then
    local hidden_cfg
    for hidden_cfg in "${FIREWALLA_HIDDEN:-/home/pi/.firewalla}/config/config.json" \
                      "${FW_PLATFORM_CUR_DIR:-/nonexistent}/files/config.json" \
                      "${FIREWALLA_HOME:-/home/pi/firewalla}/net2/config.json"; do
      [[ -f $hidden_cfg ]] || continue
      v=$(jq -r --arg n "$name" '(.hiddenFeatures // []) | index($n) != null' "$hidden_cfg" 2>/dev/null)
      [[ $v == true ]] && return 1
    done
  fi
  # before FireMain has published (early boot), the runtime override in redis
  v=$(timeout 3 redis-cli hget sys:features "$name" 2>/dev/null)
  case "$v" in
    1) return 0 ;;
    0) return 1 ;;
  esac
  # then the zssids:config cloud override, already narrowed to this platform
  # and release type by ZssidsEnginePlugin
  v=$(timeout 3 redis-cli get zssids_cloud_override 2>/dev/null | jq -r --arg n "$name" 'if has($n) then (.[$n] | tostring) else empty end' 2>/dev/null)
  case "$v" in
    true) return 0 ;;
    false) return 1 ;;
  esac
  # then the same file precedence as net2/config.js: user config, the platform
  # default, the checked-in default. `has` keeps an explicit false, which
  # `// empty` would have thrown away.
  local cfg
  for cfg in "${FIREWALLA_HIDDEN:-/home/pi/.firewalla}/config/config.json" \
             "${FW_PLATFORM_CUR_DIR:-/nonexistent}/files/config.json" \
             "${FIREWALLA_HOME:-/home/pi/firewalla}/net2/config.json"; do
    [[ -f $cfg ]] || continue
    v=$(jq -r --arg n "$name" 'if (.userFeatures // {}) | has($n) then (.userFeatures[$n] | tostring) else empty end' "$cfg" 2>/dev/null)
    case "$v" in
      true) return 0 ;;
      false) return 1 ;;
    esac
  done
  return 1
}

# the zssids binary arrives as an asset; until it is there (or if it goes
# missing) the roles resolve to the stock engines so the box never ends up
# with neither. Everything shell-side asks these, never the raw feature.
ZSSIDS_BIN=${ZSSIDS_BIN:-/home/pi/.firewalla/run/assets/zssids}

function zssids_available {
  [[ -x $ZSSIDS_BIN ]]
}

function get_flow_engine_zeek {
  if _fw_feature_on pcap_zeek_zssids && zssids_available; then echo zssids; else echo zeek; fi
}

# The IDS role exists only where PcapSuricataPlugin.isSupported() holds: a
# suricata binary on the box, or one the platform takes from its assets
# (Platform.isSuricataFromAssetsSupported, overridden per platform below). Only
# then does the plugin write listen_interfaces.rc, the interface list an
# IDS-only zssids captures on; without it zssids-ids-run could only exit, and
# suricata.service (Restart=always) would restart it forever.
SURICATA_BIN=${SURICATA_BIN:-/usr/bin/suricata}

function suricata_from_assets_supported {
  return 1
}

function suricata_role_supported {
  [[ -e $SURICATA_BIN ]] || suricata_from_assets_supported
}

function get_flow_engine_suricata {
  if _fw_feature_on pcap_suricata_zssids && zssids_available && suricata_role_supported; then echo zssids; else echo suricata; fi
}

# the roles themselves can be switched off by the box: pcap_zeek governs flow
# capture and pcap_suricata the IDS, whichever program provides them
function pcap_zeek_enabled {
  _fw_feature_on pcap_zeek
}

function pcap_suricata_enabled {
  _fw_feature_on pcap_suricata
}

function heartbeatLED {
  return 0
}

function turnOffLED {
  return 0
}

function led_boot_state() {
  return 0
}

function get_dynamic_assets_list {
  echo ""
}

function get_profile_default_name {
  echo "profile_default"
}

function beep {
  return
}

function get_tls_ko_path {
  module_name=$1
  if [[ -z $module_name ]]; then
    echo "Error: module_name is empty"
    return 1
  fi
  ko_path=${FW_PLATFORM_CUR_DIR}/files/kernel_modules/$(uname -r)/${module_name}.ko
  echo $ko_path
}

# module identity helpers, see scripts/tls_module_id.sh. Builds without MODULE_VERSION and
# without CONFIG_MODULE_SRCVERSION_ALL (orange's aarch64 6.6.104) expose no version at all,
# neither in modinfo nor under /sys/module/<m>/, so identity comes from the GNU build-id
# which both the loaded module and the .ko still carry.
TLS_MODULE_ID_SCRIPT="$(dirname "$FW_PLATFORM_DIR")/scripts/tls_module_id.sh"

# id of the bundled .ko, for recording which module was loaded (empty if undeterminable)
function get_tls_ko_id {
  "$TLS_MODULE_ID_SCRIPT" file "$1"
}

# id of the module currently loaded in the kernel (empty if undeterminable)
function get_loaded_tls_module_id {
  "$TLS_MODULE_ID_SCRIPT" loaded "$1"
}

# 0 the loaded module is the one built from this .ko, 1 it is not, 2 cannot tell
function tls_module_matches_ko {
  "$TLS_MODULE_ID_SCRIPT" same "$1" "$2"
}

function unsignedModuleAllowed {
  if [[ $(cat /sys/module/module/parameters/sig_enforce 2>/dev/null) == "Y" ]]; then
    return 1
  fi
  if grep -qE '\[(integrity|confidentiality)\]' /sys/kernel/security/lockdown 2>/dev/null; then
    return 1
  fi
  return 0
}

# load the module installed at dst_path in place of the running one, go back to ${dst_path}.orig if it does not load
function swapKernelModule {
  local module_name=$1
  local dst_path=$2
  if ! sudo rmmod "$module_name"; then
    return 1
  fi
  if sudo modprobe "$module_name"; then
    sudo "$TLS_MODULE_ID_SCRIPT" same "$module_name" "$dst_path"
    return $?
  fi
  echo "Failed to load new $module_name, fall back to the original one"
  if [[ -f ${dst_path}.orig ]]; then
    sudo cp "${dst_path}.orig" "$dst_path"
  fi
  sudo modprobe "$module_name"
  return 1
}

function installSchCakeModule {
  ko_path=${FW_PLATFORM_CUR_DIR}/files/kernel_modules/$(uname -r)/sch_cake.ko
  if [[ -f $ko_path ]]; then
    if ! modinfo sch_cake > /dev/null || [[ $(sha256sum /lib/modules/$(uname -r)/kernel/net/sched/sch_cake.ko | awk '{print $1}') != $(sha256sum $ko_path | awk '{print $1}') ]]; then
      sudo cp ${ko_path} /lib/modules/$(uname -r)/kernel/net/sched/
      sudo depmod -a
    fi
  fi

  tc_path=${FW_PLATFORM_CUR_DIR}/files/executables/$(get_os_codename)/tc
  tc_dst_path=$(which tc || echo "/sbin/tc")
  if [[ -f $tc_path ]]; then
    if [[ $(sha256sum $tc_dst_path | awk '{print $1}') != $(sha256sum $tc_path | awk '{print $1}') ]]; then
      sudo cp $tc_path $tc_dst_path
    fi
  fi
  return
}

case "$UNAME" in
  "x86_64")
    if [[ -e /etc/firewalla-release ]]; then
      BOARD=$( . /etc/firewalla-release 2>/dev/null && echo $BOARD || cat /etc/firewalla-release )
    else
      BOARD='unknown'
    fi
    case $BOARD in
      gold-pro)
        source $FW_PLATFORM_DIR/goldpro/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/goldpro
        export FIREWALLA_PLATFORM=goldpro
        ;;
      crystal)
        source $FW_PLATFORM_DIR/crystal/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/crystal
        export FIREWALLA_PLATFORM=crystal
        ;;
      *)
        source $FW_PLATFORM_DIR/gold/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/gold
        export FIREWALLA_PLATFORM=gold
        ;;
    esac
    BRO_PROC_NAME="zeek"
    BRO_PROC_COUNT=6
    export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
    ;;
  "aarch64")
    if [[ -e /etc/firewalla-release ]]; then
      BOARD=$( . /etc/firewalla-release 2>/dev/null && echo $BOARD || cat /etc/firewalla-release )
    else
      BOARD='unknown'
    fi
    case $BOARD in
      navy)
        source $FW_PLATFORM_DIR/navy/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/navy
        BRO_PROC_NAME="zeek"
        BRO_PROC_COUNT=2
        export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
        export FIREWALLA_PLATFORM=navy
        ;;
      purple)
        source $FW_PLATFORM_DIR/purple/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/purple
        BRO_PROC_NAME="zeek"
        BRO_PROC_COUNT=2
        export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
        export FIREWALLA_PLATFORM=purple
        ;;
      purple-se)
        source $FW_PLATFORM_DIR/pse/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/pse
        BRO_PROC_NAME="zeek"
        BRO_PROC_COUNT=2
        export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
        export FIREWALLA_PLATFORM=pse
        ;;
      gold-se)
        source $FW_PLATFORM_DIR/gse/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/gse
        BRO_PROC_NAME="zeek"
        BRO_PROC_COUNT=2
        export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
        export FIREWALLA_PLATFORM=gse
        ;;
      orange)
        source $FW_PLATFORM_DIR/orange/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/orange
        BRO_PROC_NAME="zeek"
        BRO_PROC_COUNT=2
        export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
        export FIREWALLA_PLATFORM=orange
        ;;
      goldplus2)
        source $FW_PLATFORM_DIR/goldplus2/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/goldplus2
        BRO_PROC_NAME="zeek"
        BRO_PROC_COUNT=2
        export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
        export FIREWALLA_PLATFORM=goldplus2
        ;;
      blue)
        source $FW_PLATFORM_DIR/blue/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/blue
        BRO_PROC_NAME="bro"
        BRO_PROC_COUNT=3
        export FIREWALLA_PLATFORM=blue
        ;;
      ubt)
        source $FW_PLATFORM_DIR/ubt/platform.sh
        FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/ubt
        BRO_PROC_NAME="zeek"
        BRO_PROC_COUNT=2
        export ZEEK_DEFAULT_LISTEN_ADDRESS=127.0.0.1
        export FIREWALLA_PLATFORM=ubt
	;;
      *)
        unset FW_PLATFORM_CUR_DIR
        unset BRO_PROC_NAME
        unset BRO_PROC_COUNT
        unset ZEEK_DEFAULT_LISTEN_ADDRESS
        ;;
    esac
    ;;
  "armv7l")
    source $FW_PLATFORM_DIR/red/platform.sh
    FW_PLATFORM_CUR_DIR=$FW_PLATFORM_DIR/red
    BRO_PROC_NAME="bro"
    BRO_PROC_COUNT=3
    export FIREWALLA_PLATFORM=red
    ;;
  *)
    ;;
esac

# ntpd platforms switch to chrony once scripts/chrony_nts.sh installs its unit, and back when it
# removes it; Platform.getNtpServiceName() resolves the same way. -f, not -e: a masked unit is a
# symlink to /dev/null
if [[ $NTP_SVC == ntp && -f /etc/systemd/system/chrony.service ]]; then
  NTP_SVC=chrony
fi

branch=$(cd "${FIREWALLA_HOME:-/home/pi/firewalla}" 2>/dev/null && git rev-parse --abbrev-ref HEAD 2>/dev/null)
if [ "$branch" = "master" ]; then
  XT_UDP_TLS_SUPPORTED=yes # it's development branch, enable xt_udp_tls for testing
fi


# bundled path of the iptables userspace extension of a tls module, empty if none is
# available for this platform/distro. Kept in one place so the install and the
# "does it need an update" check always look at the same file.
function get_tls_so_path {
  local module_name=$1 arch so_path so_path_alt
  arch=$(uname -m)
  so_path=${FW_PLATFORM_CUR_DIR}/files/shared_objects/$(get_os_codename)/lib${module_name}.so
  so_path_alt="/media/root-ro/usr/lib/${arch}-linux-gnu/xtables/lib${module_name}.so"
  if [[ -f $so_path ]]; then
    echo "$so_path"
  elif [[ -f $so_path_alt ]]; then
    echo "$so_path_alt"
  fi
}

function get_tls_so_installed_path {
  echo "/usr/lib/$(uname -m)-linux-gnu/xtables/lib$1.so"
}

# install the userspace .so only. Unlike the kernel module this touches neither the
# loaded module nor existing iptables rules, so it needs no rmmod/reload cycle.
function installTLSSharedObject {
  local module_name=$1 so_path
  so_path=$(get_tls_so_path "${module_name}")
  if [[ -z $so_path ]]; then
    echo "Error: no lib${module_name}.so available for this platform"
    return 1
  fi
  sudo install -D -v -m 644 "${so_path}" "$(dirname "$(get_tls_so_installed_path "${module_name}")")"
}

function installTLSModule() {
  uid=$(id -u pi)
  gid=$(id -g pi)
  module_name=$1
  if [[ ${module_name} = "xt_tls" && ${XT_TLS_SUPPORTED} != "yes" ]]; then
    # xt_tls is not supported on this platform ingore
    return 0
  fi
  if [[ ${module_name} = "xt_udp_tls" && ${XT_UDP_TLS_SUPPORTED} != "yes" ]]; then
    # xt_udp_tls is not supported on this platform ingore
    return 0
  fi
  if [[ ${module_name} = "xt_udp_tls" ]]; then
    local should_disable
    should_disable=$(redis-cli --raw get kernel_crash_info 2>/dev/null | jq -r '.shouldDisableUdpTls // false' 2>/dev/null)
    if [[ "$should_disable" == "true" ]]; then
      echo "Skipping xt_udp_tls: disabled due to prior kernel crash with same module version"
      return 0
    fi
  fi
  if ! lsmod | grep -wq "${module_name}"; then

    ko_path=$(get_tls_ko_path ${module_name})
    if [[ -z $ko_path ]]; then
      echo "Error: ko_path is empty"
      return 1
    fi

    if [[ -f $ko_path ]]; then
      sudo insmod ${ko_path} max_host_sets=1024 hostset_uid=${uid} hostset_gid=${gid}
    else
      sudo modprobe ${module_name} max_host_sets=1024 hostset_uid=${uid} hostset_gid=${gid}
    fi
    installTLSSharedObject ${module_name}

  fi
  if [[ ${module_name} = "xt_udp_tls" ]] && lsmod | grep -wq "xt_udp_tls"; then
    local ko_path version srcversion ko_id described crash_info updated
    ko_path=$(get_tls_ko_path xt_udp_tls)
    version=""; srcversion=""; ko_id=""
    if [[ -f "$ko_path" ]]; then
      # read it from the module image rather than through modinfo: the bundled .ko may be
      # compressed, and on gse it is xt_udp_tls.ko.<kernel checksum> (or a .ko.<compiler>
      # symlink to it), a name modinfo refuses - which used to leave this record empty
      described=$("$TLS_MODULE_ID_SCRIPT" describe "$ko_path")
      version=$(awk -F= '/^version=/{print $2; exit}' <<< "$described")
      srcversion=$(awk -F= '/^srcversion=/{print $2; exit}' <<< "$described")
      ko_id=$(awk -F= '/^id=/{print $2; exit}' <<< "$described")
    else
      # loaded by name, there is no bundled .ko to look at
      version=$(modinfo xt_udp_tls 2>/dev/null | awk '/^version:/{print $2}')
      srcversion=$(modinfo xt_udp_tls 2>/dev/null | awk '/^srcversion:/{print $2}')
    fi
    crash_info=$(redis-cli --raw get kernel_crash_info 2>/dev/null)
    [[ -z "$crash_info" ]] && crash_info='{}'
    updated=$(echo "$crash_info" | jq \
      --arg v "$version" --arg sv "$srcversion" --arg ki "$ko_id" \
      '.udpModuleVersion = {"version": $v, "srcversion": $sv, "koId": $ki} | .shouldDisableUdpTls = false' 2>/dev/null | jq -c . )
    [[ -n "$updated" ]] && redis-cli set kernel_crash_info "$updated" > /dev/null
  fi
  return
}

function before_bro {
  if [[ -d ${FW_PLATFORM_DIR}/all/hooks/before_bro ]]; then
    for script in `ls -1 ${FW_PLATFORM_DIR}/all/hooks/before_bro/*.sh`; do
      BRO_PROC_NAME="$BRO_PROC_NAME" PLATFORM_HOOK_DIR="$FW_PLATFORM_CUR_DIR/hooks/before_bro" $script
    done
  fi

  if [[ -d ${FW_PLATFORM_CUR_DIR}/hooks/before_bro ]]; then
    for script in `ls -1 ${FW_PLATFORM_CUR_DIR}/hooks/before_bro/*.sh`; do
      $script
    done
  fi
}

function after_bro {
  if [[ -d ${FW_PLATFORM_DIR}/all/hooks/after_bro ]]; then
    for script in `ls -1 ${FW_PLATFORM_DIR}/all/hooks/after_bro/*.sh`; do
      BRO_PROC_NAME="$BRO_PROC_NAME" PLATFORM_HOOK_DIR="$FW_PLATFORM_CUR_DIR/hooks/after_bro" $script
    done
  fi

  if [[ -d ${FW_PLATFORM_CUR_DIR}/hooks/after_bro ]]; then
    for script in `ls -1 ${FW_PLATFORM_CUR_DIR}/hooks/after_bro/*.sh`; do
      $script
    done
  fi
}

######### do not add function here!!! functions in base class should be defined before source each individual platform scripts #########
