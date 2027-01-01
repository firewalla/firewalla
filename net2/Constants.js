/*    Copyright 2020-2025 Firewalla Inc.
 *
 *    This program is free software: you can redistribute it and/or  modify
 *    it under the terms of the GNU Affero General Public License, version 3,
 *    as published by the Free Software Foundation.
 *
 *    This program is distributed in the hope that it will be useful,
 *    but WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *    GNU Affero General Public License for more details.
 *
 *    You should have received a copy of the GNU Affero General Public License
 *    along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

'use strict';

// NS: namespace
module.exports = {
  LOCALHOST: "127.0.0.1",
  INADDR_ANY: "0.0.0.0",
  
  NS_VPN_PROFILE: "vpn_profile",
  NS_WG_PEER: "wg_peer",
  NS_AMNEZIAWG_PEER: "awg_peer",
  NS_VIP_PROFILE: "vip",
  NS_INTERFACE: "if",
  RULE_SEQ_HI: 1,
  RULE_SEQ_REG: 2,
  RULE_SEQ_LO: 3,
  // rule purposes whose device allow/block rules are enforced in chains and a dnsmasq directory of their
  // own, switched on and off with the feature of the same name (PurposeRulePlugin)
  SWITCHED_RULE_PURPOSES: ["dap"],
  // policy ids reserved for synthetic (non-user) iptables rules.
  RESERVED_PID_ADBLOCK_TLS: 65500,
  DEFAULT_VPN_PROFILE_CN: "fishboneVPN1",

  DNS_DEFAULT_WAN_TAG: "wan",

  VPN_TYPE_OVPN: "ovpn",
  VPN_TYPE_WG: "wg",
  VPN_TYPE_AMNEZIAWG: "awg",

  INTF_AP_CTRL: "wg_ap",
  INTF_PCAP_TAP: "ifb_pcap_tap",
  INTF_PCAP_RSPAN: "ifb_pcap_rspan",
  WORKER_ID_RSPAN: "worker-rspan",

  TRUST_IP_SET: "trust:ip",
  TRUST_DOMAIN_SET: "trust:domain",

  REDIS_KEY_EID_REVOKE_SET: "sys:ept:members:revoked",
  REDIS_KEY_EPT_MEMBER_EMAILS: "sys:ept:memberEmails",
  REDIS_KEY_EPT_MEMBERS_SIGNED: "sys:ept:members:signed", // eids that have signed a message
  REDIS_KEY_EPT_MSG_ID_PREFIX: "sys:ept:msgid:", // ids of signed messages, against repeats
  REDIS_KEY_EPT_UNSIGNED_COUNT: "sys:ept:unsignedCommands",
  REDIS_KEY_EPT_PAIRED_PENDING: "sys:ept:pairedPending",
  REDIS_KEY_GROUP_NAME: "groupName",
  REDIS_KEY_DDNS_UPDATE: "ddns:update",
  REDIS_KEY_CPU_USAGE: "cpu_usage_records",
  REDIS_KEY_REDIS_KEY_COUNT: 'sys:redis:count',
  REDIS_KEY_LOCAL_DOMAIN_SUFFIX: "local:domain:suffix",
  REDIS_KEY_LOCAL_DOMAIN_NO_FORWARD: "local:domain:no_forward",
  REDIS_KEY_ETH_INFO: "sys:ethInfo",
  // where each ethernet port's counters start from for the app, i.e. what the last Reset Stats
  // set aside, plus when it happened. A key of its own because SysInfo ships sys:ethInfo as it
  // stands and the cloud keeps reading the lifetime totals there
  REDIS_KEY_ETH_INFO_BASE: "sys:ethInfo:base",
  REDIS_KEY_APP_TIME_USAGE_APPS: "app_time_usage_apps",
  REDIS_KEY_APP_TIME_USAGE_CATEGORY: "app_time_usage_category",
  REDIS_KEY_RUN_REBOOT: "run:reboot",
  REDIS_KEY_POLICY_ENFORCE_SPENT: 'policy:enforce:spend',
  REDIS_KEY_POLICY_STATE: 'policy:state',
  REDIS_KEY_EXT_SCAN_RESULT: "sys:scan:external",
  REDIS_KEY_WEAK_PWD_RESULT: "sys:scan:weak_password",
  REDIS_KEY_NSE_RESULT: "sys:scan:nse",
  REDIS_KEY_NTP_SERVER_STATUS: "sys:ntp:status", // updated only when ntp_redirect is enabled
  REDIS_KEY_NTP_TIME_SOURCE: "sys:ntp:time_source", // "nts" | "ntp", "ntp" after a server list change until a source is selected
  REDIS_KEY_NTP_SERVERS: "sys:ntp:servers", // {nts:{mode,servers},ntp:{mode,servers}} set by the app, unset means default
  REDIS_KEY_NTP_LAST_SYNCED_FROM: "sys:ntp:last_synced_from", // server name, "" for none
  REDIS_KEY_VPN_WG_PEER: 'vpn:wg:peer:', // vpn:wg:peer:{intf}:{pubkey}
  REDIS_KEY_VPN_AMNEZIAWG_PEER: 'vpn:awg:peer:', // vpn:awg:peer:{intf}:{pubkey}
  REDIS_KEY_APP_TIME_USAGE_CLOUD_CONFIG: "app_time_usage_cloud_config",
  REDIS_KEY_APP_TIME_USAGE_CONFIG: "app_time_usage_config",
  REDIS_KEY_INTERNET_TIME_USAGE_CONFIG: "internet_time_usage_config",
  REDIS_KEY_HISTORY_MSG_PREFIX: "_hx:msg:",
  REDIS_KEY_ALARM_CACHED: "_alarm:cached", // 0 to disable alarm cache, default on
  REDIS_KEY_PLUGIN_RUNENV: '_plugin:runenv',
  REDIS_KEY_HOST_ACTIVE: 'host:active:mac',
  REDIS_KEY_HOST_PINNED: 'host:pinned:mac',
  REDIS_KEY_HOST_DHCPCONF: 'host:dhcpconf:mac',
  REDIS_KEY_WIRELESS_TAG_CANDIDATE: "wireless_tag_candidate:", // wireless_tag_candidate:${mac}
  REDIS_KEY_WIRELESS_AUTO_GROUP: "wireless_auto_group:", // wireless_auto_group:${mac}
  REDIS_KEY_VIRT_WAN_GROUPS: "virt_wan_groups", // set, uuid of each virtual wan group (VPN group), whose config is in virt_wan_group:<uuid>
  REDIS_KEY_NEW_DEVICE_TAG_UNDECIDED: "new_device_tag:undecided", // hash, MAC of a device its user has not decided about -> "<network>,<group>" it was quarantined on and into, "<network>," with the quarantine-off network it arrived on
  REDIS_KEY_RADIUS_EVENTS: "event:radius", // zset of radius event json, score is ts in seconds
  REDIS_KEY_POLICY_DISTURB_CLOUD_CONFIG: "policy_disturb_cloud_config",
  REDIS_KEY_POLICY_DISTURB_CONFIG: "policy_disturb_config",
  // local redis cache of whatever the cloud hashset below returned
  REDIS_KEY_BLOCK_STATS_AGGR_CLOUD_CONFIG: "block_stats_aggr_cloud_config",
  // NOT a redis key - the name of the cloud hashset fetched via bone.hashsetAsync
  KEY_BLOCK_STATS_AGGR_CONFIG: "block_stats_aggr_config",
  REDIS_KEY_BLOCK_STATS_AGGR_PREFIX: "blockStatsAggr::",
  // zset tracking which blockStatsAggr::<ts> bucket keys actually exist (score = member = ts), so
  // readers don't have to guess bucket boundaries from the (possibly since-changed) slotSecs config
  REDIS_KEY_BLOCK_STATS_AGGR_INDEX: "blockStatsAggr:index",
  // index of the older per-device blockStats::<ts> buckets, no longer written, only trimmed
  REDIS_KEY_BLOCK_STATS_INDEX: "blockStats:index",
  // time series key prefix of a block stats aggrCounter, followed by its counter key, e.g. block::country::RU
  TS_KEY_BLOCK_STATS_AGGR_COUNTER_PREFIX: "blockStatsAggrCounter:",
  // zset of the aggrCounter keys hit in the last 7 days, score = the last hit ts
  REDIS_KEY_BLOCK_STATS_AGGR_COUNTER_INDEX: "blockStatsAggrCounter:index",
  // local redis cache of whatever the cloud hashset below returned
  REDIS_KEY_BLOCK_ALARM_CLOUD_CONFIG: "block_alarm_cloud_config",
  // NOT a redis key - the name of the cloud hashset fetched via bone.hashsetAsync
  KEY_BLOCK_ALARM_CONFIG: "block_alarm_config",
  // local redis cache of whatever the cloud hashset below returned
  REDIS_KEY_EVENT_SUMMARY_CLOUD_CONFIG: "event_summary_cloud_config",
  // NOT a redis key - the name of the cloud hashset fetched via bone.hashsetAsync
  KEY_EVENT_SUMMARY_CONFIG: "event_summary_config",
  // local redis cache of whatever the cloud hashset below returned
  REDIS_KEY_ZSSIDS_CLOUD_CONFIG: "zssids_cloud_config",
  // NOT a redis key - the name of the cloud hashset fetched via bone.hashsetAsync
  KEY_ZSSIDS_CONFIG: "zssids:config",
  // the part of zssids:config for this platform and release type, read by platform.sh at early boot
  REDIS_KEY_ZSSIDS_CLOUD_OVERRIDE: "zssids_cloud_override",
  REDIS_KEY_EVENT_SUMMARY_PREFIX: "eventSummary::", // eventSummary::<key>::<du>::<bucketTs>
  // zset tracking which eventSummary bucket keys actually exist (score = bucketTs, member = the
  // full key string), so readers don't have to reconstruct bucket boundaries from the current config
  REDIS_KEY_EVENT_SUMMARY_INDEX: "eventSummary:index",
  // local redis cache of whatever the cloud hashset below returned
  REDIS_KEY_EVENT_CLASSIFIER_CLOUD_CONFIG: "event_classifier_cloud_config",
  // NOT a redis key - the name of the cloud hashset fetched via bone.hashsetAsync
  KEY_EVENT_CLASSIFIER_CONFIG: "event_classifier_config",
  // local redis cache of whatever the cloud hashset below returned
  REDIS_KEY_INVALID_CERT_IGNORED_ISSUERS_CLOUD_CONFIG: "invalid_cert_ignored_issuers_cloud_config",
  // NOT a redis key - the name of the cloud hashset fetched via bone.hashsetAsync, a JSON array of DN strings
  KEY_INVALID_CERT_IGNORED_ISSUERS: "invalid_cert_ignored_issuers",
  // local redis cache of whatever the cloud hashset below returned
  REDIS_KEY_INVALID_CERT_ISSUER_BLACKLIST_CLOUD_CONFIG: "invalid_cert_issuer_blacklist_cloud_config",
  // NOT a redis key - the name of the cloud hashset fetched via bone.hashsetAsync, a JSON array of DN strings
  KEY_INVALID_CERT_ISSUER_BLACKLIST: "invalid_cert_issuer_blacklist",
  REDIS_KEY_NOISE_DOMAIN_CLOUD_CONFIG: "noise_domain_cloud_config",
  REDIS_KEY_NOISE_DOMAIN_CONFIG: "noise_domain",
  REDIS_KEY_FLOW_SIGNATURE_CLOUD_CONFIG: "flow_signature_cloud_config",
  REDIS_KEY_FLOW_SIGNATURE_CONFIG: "flow_signature_config",
  REDIS_KEY_MSP_DATA: "ext.guardian.data",
  REDIS_KEY_DATA_PLAN_SETTINGS: "sys:data:plan",
  REDIS_KEY_MSP_SYNC_OPS: "msp_sync_ops",
  REDIS_KEY_EID_BLACKLIST: "sys:eid:blacklist",
  REDIS_KEY_APP_MIN_VERSION: "sys:version:app:min:platform",

  REDIS_CHANNEL_FLOW_BLOCK: "flow:block",

  REDIS_HKEY_NSE_DHCP: "dhcp",
  REDIS_HKEY_CONN_OINTF: "oIntf",
  REDIS_HKEY_CONN_HOST: "host",
  REDIS_HKEY_CONN_APID: "apid", // allow rule id
  REDIS_HKEY_CONN_RPID: "rpid", // route rule id
  REDIS_HKEY_CONN_DPID: "dpid", // disturb rule id
  REDIS_HKEY_CONN_BPID: "bpid", // block rule id; presence flags the 5-tuple as blocked
  REDIS_HKEY_CONN_BPID_TS: "bpidts", // epoch seconds bpid was last (re)written; ages the marker off its own write time

  NO_LIMIT_HIGH_PRIO_CLASS_ID: 0x1001,
  NO_LIMIT_REG_PRIO_CLASS_ID: 0x1002,
  NO_LIMIT_LOW_PRIO_CLASS_ID: 0x1003,

  REDIS_KEY_NTP_OFF_SET: "ntp_off_set",

  ST_INIT: 'init',
  ST_PENDING: 'pending',
  ST_READY: 'ready',
  ST_ACTIVATED: 'active',
  ST_IGNORE: 'ignore',
  ST_TIMEOUT: 'timeout',

  FW_OUI: "20:6D:31",
  FW_AP_MAC_PREFIX: "20:6D:31:6",
  FW_AP_CEILING_MAC_PREFIX: "20:6D:31:7",
  FW_AP_DEFAULT_DHCP_HOSTNAME: "FirewallaAP",
  VPN_ROUTE_MARK_KEY_PREFIX: "fwmark:vpn",

  NOTIF_CATEGORY_WEAK_PASSWORD_SCAN: "com.firewalla.category.weak_password_scan",
  NOTIF_CATEGORY_TIME_LIMITS: "com.firewalla.category.time_limits",
  NOTIF_CATEGORY_PHONE_PAIRED: "com.firewalla.category.phone_paired",
  NOTIF_CATEGORY_CAPTIVE_PORTAL_LOGIN: "com.firewalla.category.captive_portal_login",
  NOTIF_CATEGORY_NETWORK_EVENT: "com.firewalla.category.network_event",

  STATE_EVENT_DNS_SERVICE: "dns_service",
  STATE_EVENT_NIC_SPEED: "nic_speed",

  REDIS_KEY_MONITOR_BAD_SINCE: "metric:monitor:bad_since",

  ACL_VPN_CLIENT_WAN_PREFIX: "VC:",
  ACL_VIRT_WAN_GROUP_PREFIX: "VWG:",

  WAN_TYPE_SINGLE: "single",
  WAN_TYPE_FAILOVER: "primary_standby",
  WAN_TYPE_LB: "load_balance",

  VC_INTF_PREFIX: "vpn_",

  TAG_TYPE_DEVICE: "device",
  TAG_TYPE_USER: "user",
  TAG_TYPE_GROUP: "group",
  TAG_TYPE_SSID: "ssid",

  TAG_TYPE_MAP: {
    device: {
      redisIndexKey: "tag:device:active",
      redisKeyPrefix: "deviceTag:uid:",
      initDataKey: "deviceTags",
      policyKey: "deviceTags",
      flowKey: "dTags",
      alarmIdKey: "p.dtag.ids",
      alarmNameKey: "p.dtag.names",
      ruleTagPrefix: "deviceTag:",
      needAppTimeInInitData: false,
    },
    user: {
      redisIndexKey: "tag:user:active",
      redisKeyPrefix: "userTag:uid:",
      initDataKey: "userTags",
      policyKey: "userTags",
      flowKey: "userTags",
      alarmIdKey: "p.utag.ids",
      alarmNameKey: "p.utag.names",
      ruleTagPrefix: "userTag:",
      needAppTimeInInitData: true,
    },
    group: {
      redisIndexKey: "tag:group:active",
      redisKeyPrefix: "tag:uid:",
      initDataKey: "tags",
      policyKey: "tags",
      flowKey: "tags",
      alarmIdKey: "p.tag.ids",
      alarmNameKey: "p.tag.names",
      ruleTagPrefix: "tag:",
      needAppTimeInInitData: false
    },
    ssid: {
      redisIndexKey: "tag:ssid:active",
      redisKeyPrefix: "ssidTag:uid:",
      initDataKey: "ssidTags",
      policyKey: "ssidTags",
      flowKey: "ssidTags",
      alarmIdKey: "p.ssidtag.ids",
      alarmNameKey: "p.ssidtag.names",
      ruleTagPrefix: "ssidTag:",
      needAppTimeInInitData: false
    }
  },

  IPTABLES_LOG_PREFIX_AUDIT: '[FW_ADT]',

  FEATURE_AUDIT_LOG: "acl_audit",
  FEATURE_LOCAL_AUDIT_LOG: "local_audit",
  FEATURE_LOCAL_FLOW: "local_flow",
  // the pcap roles themselves: which capture / IDS work the box wants
  FEATURE_PCAP_ZEEK: "pcap_zeek",
  FEATURE_PCAP_SURICATA: "pcap_suricata",
  // zssids takes the zeek / suricata role (net2/FlowEngine.js, scripts/zssids-engine.sh)
  FEATURE_PCAP_ZEEK_ZSSIDS: "pcap_zeek_zssids",
  FEATURE_PCAP_SURICATA_ZSSIDS: "pcap_suricata_zssids",
  FEATURE_VPN_DISCONNECT: "vpn_disconnect",
  FEATURE_VPN_RESTORE: "vpn_restore",
  FEATURE_QUIC_LOG: "quic_log_reader",
  
  // all features starting with msp_ will be automatically disabled when box has left msp
  FEATURE_MSP_SYNC_OPS: "msp_sync_ops",

  POLICY_KEY_ISOLATION: "isolation",
  POLICY_KEY_SSID_PSK: "ssidPSK",
  POLICY_KEY_WIFI_AUTO_GROUP: "wifiAutoGroup",

  QOS_MODE_ADAPTIVE: "adaptive",
  QOS_MAX_BANDWIDTH_MBPS: 10240, // 10Gbps

  LOG_PREFIX_QUIC: '[FW_QUIC]:',

  POLICY_EXTRA_TIME_LIMIT_MODE_AUTO: "auto",
  POLICY_EXTRA_TIME_LIMIT_MODE_OFF: "off",
  POLICY_EXTRA_TIME_LIMIT_MODE_MANUAL: "manual",

  GLOBAL_ALLOW_DOMAIN_RULE_HIT: -2,

  // time series granularities, part of the timedTraffic:<key>:<granularity>:<ts> redis keys
  TS_GRAN_1MINUTE: "1minute",
  TS_GRAN_15MINUTES: "15minutes",
  TS_GRAN_1HOUR: "1hour",
  TS_GRAN_1DAY: "1day",
  TS_GRAN_1MONTH: "1month",

  // a plain file name: no path separators, so a value matching this cannot leave the directory it
  // is resolved against. use it wherever an untrusted value becomes a path component
  REGEX_FILENAME: /^[a-z0-9][a-z0-9._-]*$/i,

  // matches if a value contains any control character. use it on untrusted values that end up in a
  // line-oriented config file or on the stdin of a command interpreter, where a line break in the
  // value injects a directive or a command
  REGEX_CONTROL_CHARS: /[\x00-\x1f\x7f]/,

  // same as above but tolerates CR and LF, for free text fields that are never written to a config
  // file or a command line
  REGEX_CONTROL_CHARS_MULTILINE: /[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]/,
};
