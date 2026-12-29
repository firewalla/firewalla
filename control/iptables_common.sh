#!/bin/bash

: "${FIREWALLA_HOME:=/home/pi/firewalla}"
: "${FIREWALLA_HIDDEN:=/home/pi/.firewalla}"

# shellcheck source=../platform/platform.sh
source "${FIREWALLA_HOME}/platform/platform.sh"

BLUE_HOLE_IP="198.51.100.100"

: "${FW_PROBABILITY:=0.9}"
: "${FW_QOS_PROBABILITY:=0.999}"
: "${WAN_INPUT_DROP_RATE_LIMIT:=10}"

# callers run these scripts under sudo, so no command below is prefixed with sudo
if [[ $EUID -ne 0 ]]; then
  echo "$(basename "$0") must run as root" >&2
  exit 1
fi

which ipset &>/dev/null || apt-get install -y ipset

mkdir -p "${FIREWALLA_HIDDEN}"/run/iptables
# FireMain writes its own restore files here as pi
chown pi:pi "${FIREWALLA_HIDDEN}"/run/iptables

ipset4_file=${FIREWALLA_HIDDEN}/run/iptables/ipset4
ipset_file=${FIREWALLA_HIDDEN}/run/iptables/ipset.script

reset_ipset() {
cat << EOF > "$ipset4_file"
# bidirection
create block_ip_set hash:ip family inet hashsize 16384 maxelem 65536
create block_domain_set hash:ip family inet hashsize 16384 maxelem 65536
create block_conn_set hash:ip,port,ip family inet hashsize 16384 maxelem 65536 timeout 300
create block_net_set hash:net family inet hashsize 4096 maxelem 65536
create sec_block_ip_set hash:ip family inet hashsize 16384 maxelem 65536
create sec_block_domain_set hash:ip family inet hashsize 16384 maxelem 65536
create sec_block_conn_set hash:ip,port,ip family inet hashsize 16384 maxelem 65536 timeout 300
create sec_block_net_set hash:net family inet hashsize 4096 maxelem 65536
# inbound
create block_ib_ip_set hash:ip family inet hashsize 16384 maxelem 65536
create block_ib_domain_set hash:ip family inet hashsize 16384 maxelem 65536
create block_ib_net_set hash:net family inet hashsize 4096 maxelem 65536
create block_ib_conn_set hash:ip,port,ip family inet hashsize 16384 maxelem 65536 timeout 300
# outbound
create block_ob_ip_set hash:ip family inet hashsize 16384 maxelem 65536
create block_ob_domain_set hash:ip family inet hashsize 16384 maxelem 65536
create block_ob_net_set hash:net family inet hashsize 4096 maxelem 65536
create block_ob_conn_set hash:ip,port,ip family inet hashsize 16384 maxelem 65536 timeout 300

# bidirection
create allow_ip_set hash:ip family inet hashsize 16384 maxelem 65536
create allow_domain_set hash:ip family inet hashsize 16384 maxelem 65536
create allow_net_set hash:net family inet hashsize 4096 maxelem 65536
# inbound
create allow_ib_ip_set hash:ip family inet hashsize 16384 maxelem 65536
create allow_ib_domain_set hash:ip family inet hashsize 16384 maxelem 65536
create allow_ib_net_set hash:net family inet hashsize 4096 maxelem 65536
# outbound
create allow_ob_ip_set hash:ip family inet hashsize 16384 maxelem 65536
create allow_ob_domain_set hash:ip family inet hashsize 16384 maxelem 65536
create allow_ob_net_set hash:net family inet hashsize 4096 maxelem 65536

create monitored_ip_set hash:ip family inet hashsize 128 maxelem 65536

# This is to ensure all ipsets are empty when initializing
flush block_ip_set
flush block_domain_set
flush block_conn_set
flush block_net_set
flush sec_block_ip_set
flush sec_block_domain_set
flush sec_block_conn_set
flush sec_block_net_set
flush block_ib_ip_set
flush block_ib_domain_set
flush block_ib_net_set
flush block_ib_conn_set
flush block_ob_ip_set
flush block_ob_domain_set
flush block_ob_net_set
flush block_ob_conn_set
flush allow_ip_set
flush allow_domain_set
flush allow_net_set
flush allow_ib_ip_set
flush allow_ib_domain_set
flush allow_ib_net_set
flush allow_ob_ip_set
flush allow_ob_domain_set
flush allow_ob_net_set

flush monitored_ip_set

EOF

{
cat << EOF
create acl_off_mac_set hash:mac
create acl_off_set list:set
create no_dns_caching_mac_set hash:mac
create no_dns_caching_set list:set
create monitored_net_set list:set

create qos_off_mac_set hash:mac
create qos_off_set list:set

create ntp_off_set list:set

create new_dev_network_set list:set
# devices exempt from the new-device quarantine early block: their MACs, and their per-host IP sets for the
# destination side. Never flushed here: the previous run's rules stay in the kernel across a FireMain
# restart and would block every device until the refill
create new_dev_exempt_mac_set hash:mac
create new_dev_exempt_set list:set

create match_dns_port_set bitmap:port range 0-65535

flush acl_off_mac_set
flush acl_off_set
add acl_off_set acl_off_mac_set

flush no_dns_caching_mac_set
flush no_dns_caching_set
add no_dns_caching_set no_dns_caching_mac_set
flush monitored_net_set

flush qos_off_mac_set
flush qos_off_set
add qos_off_set qos_off_mac_set

flush ntp_off_set
flush new_dev_network_set

EOF

cat "$ipset4_file"

# v4 specific entries
cat << EOF
create match_all_set4 hash:net maxelem 16
flush match_all_set4
add match_all_set4 0.0.0.0/1
add match_all_set4 128.0.0.0/1
add match_dns_port_set 53

create c_network_gateway_set list:set
flush c_network_gateway_set

add block_ip_set ${BLUE_HOLE_IP}

# create a list of set which stores net set of lan networks
create c_lan_set list:set
flush c_lan_set

EOF

# dupe common entries from v4 to v6
sed -E "s/_(ip|domain|net|conn)_set/_\1_set6/" "$ipset4_file" |
  sed "s/ inet / inet6 /"

# v6 specific entries
cat << EOF
create monitored_ip_set6 hash:ip family inet6 hashsize 1024 maxelem 65536
create match_all_set6 hash:net family inet6 maxelem 16

flush match_all_set6
add match_all_set6 ::/1
add match_all_set6 8000::/1

flush monitored_ip_set6

EOF
} > "$ipset_file"

if [[ "${DRY_RUN:-false}" == "false" ]]; then
  ipset restore -! --file "$ipset_file"
else
  echo "Would restore ipset from: $ipset_file"
fi

# the sets zssids adds "server,proto:port,device" to when a drop rule matches (its --block-set, IPv6 with
# "6" appended). They stay out of the file above: FireMain swaps every set of that file for an empty copy
# when it starts, which would drop the servers zssids blocked. Created here once, kept across restarts.
# The timeout is the --block-timeout scripts/zssids-engine.sh passes zssids
ipset create -exist zssids_block_set hash:ip,port,ip family inet hashsize 16384 maxelem 65536 timeout 3600
ipset create -exist zssids_block_set6 hash:ip,port,ip family inet6 hashsize 16384 maxelem 65536 timeout 3600
}


reset_ip_rules() {
  for fam in "-4" "-6"; do
    # priorities 100-199 are reserved for other services on the box and never touched here
    ip $fam rule list |
      grep -vE "^(1[0-9][0-9]|499|500|501|1001|2001|3000|3001|4001|5001|5002|5999|6001|7001|8001|9001|10001):" |
      # keep the priority: without it the delete takes the first rule with the same selector,
      # which can be one of the priorities excluded above
      sed 's/^\([0-9]*\):/pref \1 /' |
      while IFS= read -r line; do
        ip $fam rule del $line
      done

    ip $fam rule add pref 0 from all lookup local
    ip $fam rule add pref 32766 from all lookup main
    ip $fam rule add pref 32767 from all lookup default
  done
}


iptables_file=${FIREWALLA_HIDDEN}/run/iptables/iptables.script
ip6tables_file=${FIREWALLA_HIDDEN}/run/iptables/ip6tables.script

# ============= filter =============
filter_file=${FIREWALLA_HIDDEN}/run/iptables/filter

# ACL off exempts local flows both ways, and otherwise only connections the acl off device started.
# both ends must be local for the local rules: box-wide acl off puts match-all sets in acl_off_set
acl_off_return_rules() {
cat << EOF
-A $1 -m set --match-set acl_off_set src,src -m set --match-set monitored_net_set src,src -m set --match-set monitored_net_set dst,dst -j RETURN
-A $1 -m set --match-set acl_off_set dst,dst -m set --match-set monitored_net_set src,src -m set --match-set monitored_net_set dst,dst -j RETURN
-A $1 -m set --match-set acl_off_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -j RETURN
-A $1 -m set --match-set acl_off_set dst,dst -m set ! --match-set monitored_net_set src,src -m conntrack --ctdir REPLY -j RETURN
EOF
}

create_filter_table() {
cat << EOF > "$filter_file"
-N FW_OUTPUT

-N FW_FORWARD

-N FW_FORWARD_LOG


# INPUT chain protection
-N FW_INPUT_ACCEPT

-N FW_INPUT_DROP

-N FW_INPUT_FWAPC_PAIRING

-N FW_PLAIN_DROP
-A FW_PLAIN_DROP -j CONNMARK --set-xmark 0x200/0x80000200
-A FW_PLAIN_DROP -p tcp -m set ! --match-set monitored_net_set src,src -j DROP
-A FW_PLAIN_DROP -p tcp -m set --match-set monitored_net_set src,src -j REJECT --reject-with tcp-reset
-A FW_PLAIN_DROP -p udp -m set ! --match-set monitored_net_set src,src -j DROP
-A FW_PLAIN_DROP -p udp -m set --match-set monitored_net_set src,src -j REJECT --reject-with icmp-port-unreachable
-A FW_PLAIN_DROP -j DROP

# alarm and drop, this should only be hit when rate limit is exceeded
-N FW_RATE_EXCEEDED_DROP
# comment out this line as FW_ALM is not intended for this use
# -A FW_RATE_EXCEEDED_DROP -m hashlimit --hashlimit-upto 1/minute --hashlimit-mode srcip --hashlimit-name fw_rate_exceeded_drop -j LOG --log-prefix "[FW_ALM]SEC=1 "
-A FW_RATE_EXCEEDED_DROP -j FW_PLAIN_DROP

# drop log chain
-N FW_DROP_LOG
-N FW_RATE_LIMITED_DROP
-A FW_RATE_LIMITED_DROP -j FW_DROP_LOG
-A FW_RATE_LIMITED_DROP -j FW_PLAIN_DROP
# multi protocol block chain
-N FW_DROP
$(acl_off_return_rules FW_DROP)
# do not generate too many logs for flows from same (srcip, dstip, dstport)
-A FW_DROP -m hashlimit --hashlimit-upto 1/second --hashlimit-mode srcip,dstip,dstport --hashlimit-name fw_drop_htable -j FW_RATE_LIMITED_DROP
-A FW_DROP -j FW_RATE_EXCEEDED_DROP

# security drop log chain
-N FW_SEC_DROP_LOG
-N FW_SEC_RATE_LIMITED_DROP
-A FW_SEC_RATE_LIMITED_DROP -j FW_SEC_DROP_LOG
-A FW_SEC_RATE_LIMITED_DROP -j FW_PLAIN_DROP
# multi protocol block chain
-N FW_SEC_DROP
$(acl_off_return_rules FW_SEC_DROP)
-A FW_SEC_DROP -m hashlimit --hashlimit-upto 1/second --hashlimit-mode srcip,dstip,dstport --hashlimit-name fw_drop_htable -j FW_SEC_RATE_LIMITED_DROP
-A FW_SEC_DROP -j FW_RATE_EXCEEDED_DROP

# tls drop log chain
-N FW_TLS_DROP_LOG
-N FW_TLS_RATE_LIMITED_DROP
-A FW_TLS_RATE_LIMITED_DROP -j FW_TLS_DROP_LOG
-A FW_TLS_RATE_LIMITED_DROP -j FW_PLAIN_DROP
# multi protocol block chain
-N FW_TLS_DROP
$(acl_off_return_rules FW_TLS_DROP)
-A FW_TLS_DROP -m hashlimit --hashlimit-upto 1/second --hashlimit-mode srcip,dstip,dstport --hashlimit-name fw_drop_htable -j FW_TLS_RATE_LIMITED_DROP
-A FW_TLS_DROP -j FW_RATE_EXCEEDED_DROP

# security tls drop log chain
-N FW_SEC_TLS_DROP_LOG
-N FW_SEC_TLS_RATE_LIMITED_DROP
-A FW_SEC_TLS_RATE_LIMITED_DROP -j FW_SEC_TLS_DROP_LOG
-A FW_SEC_TLS_RATE_LIMITED_DROP -j FW_PLAIN_DROP
# multi protocol block chain
-N FW_SEC_TLS_DROP
$(acl_off_return_rules FW_SEC_TLS_DROP)
-A FW_SEC_TLS_DROP -m hashlimit --hashlimit-upto 1/second --hashlimit-mode srcip,dstip,dstport --hashlimit-name fw_drop_htable -j FW_SEC_TLS_RATE_LIMITED_DROP
-A FW_SEC_TLS_DROP -j FW_RATE_EXCEEDED_DROP

# WAN inbound drop log chain
-N FW_WAN_IN_DROP_LOG
# WAN inbound drop chain
-N FW_WAN_IN_DROP
# if it is not a TCP-SYN packet, simply drop it without logging, this may match packets that belong to a already terminated TCP connection
-A FW_WAN_IN_DROP -p tcp -m tcp ! --tcp-flags SYN,ACK SYN -j DROP
-A FW_WAN_IN_DROP -m limit --limit ${WAN_INPUT_DROP_RATE_LIMIT}/second -j FW_WAN_IN_DROP_LOG
-A FW_WAN_IN_DROP -j DROP

# log allow rule
-N FW_ACCEPT_LOG
-A FW_ACCEPT_LOG -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -j LOG --log-prefix "[FW_ADT]A=A D=O CD=O "
-A FW_ACCEPT_LOG -m set ! --match-set monitored_net_set src,src -m set --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -j LOG --log-prefix "[FW_ADT]A=A D=I CD=O "
-A FW_ACCEPT_LOG -m set --match-set monitored_net_set src,src -m set --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -j LOG --log-prefix "[FW_ADT]A=A D=L CD=O "

# add FW_ACCEPT_DEFAULT to the end of FORWARD chain
-N FW_ACCEPT_DEFAULT_LOG
-N FW_ACCEPT_DEFAULT_RATE
-N FW_ACCEPT_DEFAULT
-A FW_ACCEPT_DEFAULT -j CONNMARK --set-xmark 0x80000000/0x80000000
-A FW_ACCEPT_DEFAULT -p tcp -m conntrack --ctstate NEW --ctdir ORIGINAL -m connbytes --connbytes 1:1 --connbytes-dir original --connbytes-mode packets -j FW_ACCEPT_DEFAULT_RATE
-A FW_ACCEPT_DEFAULT -p udp -m conntrack --ctstate NEW --ctdir ORIGINAL -m connbytes --connbytes 1:1 --connbytes-dir original --connbytes-mode packets -j FW_ACCEPT_DEFAULT_RATE
# match if FIN/RST flag is set, this is a complement in case TCP SYN is not matched during service restart
-A FW_ACCEPT_DEFAULT -p tcp -m tcp ! --tcp-flags RST,FIN NONE -m conntrack --ctdir ORIGINAL -j FW_ACCEPT_DEFAULT_RATE
-A FW_ACCEPT_DEFAULT -j ACCEPT
-A FW_ACCEPT_DEFAULT_RATE -m hashlimit --hashlimit-upto 8/second --hashlimit-burst 10 --hashlimit-mode srcip,dstip,dstport --hashlimit-name fw_conn_htable -j FW_ACCEPT_DEFAULT_LOG
-A FW_ACCEPT_DEFAULT_LOG -m addrtype --dst-type UNICAST -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -j LOG --log-prefix "[FW_ADT]A=C D=O "
-A FW_ACCEPT_DEFAULT_LOG -m addrtype --src-type UNICAST -m set ! --match-set monitored_net_set src,src -m set --match-set monitored_net_set dst,dst -j LOG --log-prefix "[FW_ADT]A=C D=I "

# Enforce local-only scope for ULA traffic; block WAN traversal to prevent spoofing and leakage.
-N FW_ULA_LOCAL_ONLY
-A FW_ULA_LOCAL_ONLY -j FW_ACCEPT_DEFAULT

# accept allow rules
-N FW_ACCEPT
-A FW_ACCEPT -m conntrack --ctstate NEW -m hashlimit --hashlimit-upto 100/second --hashlimit-mode srcip --hashlimit-name fw_accept -j FW_ACCEPT_LOG
# some flows may be accepted when it is already established, this is a complement to the above rule
-A FW_ACCEPT -m connmark --mark 0x0/0x80000000 -m hashlimit --hashlimit-upto 100/second --hashlimit-mode srcip --hashlimit-name fw_accept -j FW_ACCEPT_LOG
-A FW_ACCEPT -j FW_ACCEPT_DEFAULT

# WAN outgoing INVALID state check
-N FW_WAN_INVALID_DROP
# drop INVALID packets
-A FW_FORWARD -m conntrack --ctstate INVALID -m set --match-set c_lan_set src,src -j FW_WAN_INVALID_DROP

-N FW_FORWARD_FASTPATH
-A FW_FORWARD -j FW_FORWARD_FASTPATH

# set the highest bit in connmark by default, if the connection is blocked, the bit will be cleared before DROP
# only set once for NEW connection, for packets that may not fall into FW_ACCEPT_DEFAULT, this rule will set the bit, e.g., rules in FW_UPNP_ACCEPT created by miniupnpd
-A FW_FORWARD -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x80000000/0x80000000

# accept all multicast and broadcast requests in FORWARD chain
-A FW_FORWARD -m addrtype --dst-type MULTICAST -j FW_ACCEPT_DEFAULT
-A FW_FORWARD -m addrtype --dst-type BROADCAST -j FW_ACCEPT_DEFAULT

-A FW_FORWARD -s fc00::/7 -m set ! --match-set monitored_net_set src,src -m set --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -j FW_ULA_LOCAL_ONLY
-A FW_FORWARD -d fc00::/7 -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir REPLY -j FW_ULA_LOCAL_ONLY

# jump to FW_FORWARD_LOG after set CONNMARK for logging
-A FW_FORWARD -j FW_FORWARD_LOG
# do not check reply packets of a inbound connection, this is mainly for upnp allow rule implementation, which only accepts packets in original direction
-A FW_FORWARD -m conntrack --ctdir REPLY -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -j ACCEPT

# do not block network gateway
-A FW_FORWARD -m set --match-set c_network_gateway_set src -j FW_ACCEPT_DEFAULT
-A FW_FORWARD -m set --match-set c_network_gateway_set dst -j FW_ACCEPT_DEFAULT

# initialize alarm chain
-N FW_ALARM
-A FW_FORWARD -m conntrack --ctdir ORIGINAL -j FW_ALARM
-N FW_ALARM_DEV
-A FW_ALARM -j FW_ALARM_DEV
-N FW_ALARM_DEV_G
-A FW_ALARM -j FW_ALARM_DEV_G
-N FW_ALARM_NET
-A FW_ALARM -j FW_ALARM_NET
-N FW_ALARM_NET_G
-A FW_ALARM -j FW_ALARM_NET_G
-N FW_ALARM_GLOBAL
-A FW_ALARM -j FW_ALARM_GLOBAL


# initialize firewall high priority chain
-N FW_FIREWALL_HI
-A FW_FORWARD -j FW_FIREWALL_HI
# device high priority block/allow chains
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_ALLOW_HI
# dap rules of this tier, jumped to from the chain above only while the dap feature is on
-N FW_DAP_DEV_ALLOW_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_DEV_ALLOW_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_BLOCK_HI
-N FW_DAP_DEV_BLOCK_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_DEV_BLOCK_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_DROP
# device group high priority block/allow chains
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_G_ALLOW_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_DEV_G_ALLOW_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_G_BLOCK_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_DEV_G_BLOCK_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_DROP
# network high priority block/allow chains
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_ALLOW_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_NET_ALLOW_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_BLOCK_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_NET_BLOCK_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_DROP
# network group high priority block/allow chains
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_G_ALLOW_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_NET_G_ALLOW_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_G_BLOCK_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_NET_G_BLOCK_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_DROP
# global high priority block/allow chains
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_GLOBAL_ALLOW_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_GLOBAL_ALLOW_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_HI -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_GLOBAL_BLOCK_HI
-A FW_FIREWALL_HI -j FW_FIREWALL_GLOBAL_BLOCK_HI
-A FW_FIREWALL_HI -m mark ! --mark 0x0/0xffff -j FW_DROP
# security block ipset in global high priority chain
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_ip_set src -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_ip_set dst -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_domain_set src -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_domain_set dst -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_conn_set src,src,dst -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_conn_set dst,dst,src -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_net_set src -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set sec_block_net_set dst -j FW_SEC_DROP

# initialize firewall regular chain
-N FW_FIREWALL
-A FW_FORWARD -j FW_FIREWALL
# device block/allow chains
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_ALLOW
-N FW_DAP_DEV_ALLOW
-A FW_FIREWALL -j FW_FIREWALL_DEV_ALLOW
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_BLOCK
-N FW_DAP_DEV_BLOCK
-A FW_FIREWALL -j FW_FIREWALL_DEV_BLOCK
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_DROP
# initialize device isolation chain
-N FW_FIREWALL_DEV_ISOLATION
-A FW_FIREWALL -j FW_FIREWALL_DEV_ISOLATION
-A FW_FIREWALL_DEV_ISOLATION -m set --match-set acl_off_set src,src -j RETURN
-A FW_FIREWALL_DEV_ISOLATION -m set --match-set acl_off_set dst,dst -j RETURN
# device group block/allow chains
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_G_ALLOW
-A FW_FIREWALL -j FW_FIREWALL_DEV_G_ALLOW
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_G_BLOCK
-A FW_FIREWALL -j FW_FIREWALL_DEV_G_BLOCK
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_DROP
# initialize group isolation chain
-N FW_FIREWALL_DEV_G_ISOLATION
-A FW_FIREWALL -j FW_FIREWALL_DEV_G_ISOLATION
-A FW_FIREWALL_DEV_G_ISOLATION -m set --match-set acl_off_set src,src -j RETURN
-A FW_FIREWALL_DEV_G_ISOLATION -m set --match-set acl_off_set dst,dst -j RETURN
# network block/allow chains
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_ALLOW
-A FW_FIREWALL -j FW_FIREWALL_NET_ALLOW
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_BLOCK
-A FW_FIREWALL -j FW_FIREWALL_NET_BLOCK
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_DROP
# initialize network isolation chain
-N FW_FIREWALL_NET_ISOLATION
-A FW_FIREWALL -j FW_FIREWALL_NET_ISOLATION
-A FW_FIREWALL_NET_ISOLATION -m set --match-set acl_off_set src,src -j RETURN
-A FW_FIREWALL_NET_ISOLATION -m set --match-set acl_off_set dst,dst -j RETURN
# network group block/allow chains
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_G_ALLOW
-A FW_FIREWALL -j FW_FIREWALL_NET_G_ALLOW
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_G_BLOCK
-A FW_FIREWALL -j FW_FIREWALL_NET_G_BLOCK
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_DROP
# global block/allow chains
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_GLOBAL_ALLOW
-A FW_FIREWALL -j FW_FIREWALL_GLOBAL_ALLOW
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_GLOBAL_BLOCK
-A FW_FIREWALL -j FW_FIREWALL_GLOBAL_BLOCK
-A FW_FIREWALL -m mark ! --mark 0x0/0xffff -j FW_DROP

# bidirection
-A FW_FIREWALL_GLOBAL_ALLOW -m set --match-set allow_ip_set src -m set --match-set monitored_net_set dst,dst -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_ALLOW -m set --match-set allow_ip_set dst -m set --match-set monitored_net_set src,src -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_ALLOW -m set --match-set allow_domain_set src -m set --match-set monitored_net_set dst,dst -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_ALLOW -m set --match-set allow_domain_set dst -m set --match-set monitored_net_set src,src -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_ALLOW -m set --match-set allow_net_set src -m set --match-set monitored_net_set dst,dst -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_ALLOW -m set --match-set allow_net_set dst -m set --match-set monitored_net_set src,src -j FW_ACCEPT

-N FW_FW_GLOBAL_ALLOW_OR
-N FW_FW_GLOBAL_ALLOW_OR_OB
-N FW_FW_GLOBAL_ALLOW_OR_IB
-A FW_FIREWALL_GLOBAL_ALLOW -m conntrack --ctdir ORIGINAL -j FW_FW_GLOBAL_ALLOW_OR
-A FW_FW_GLOBAL_ALLOW_OR -m set --match-set monitored_net_set src,src -j FW_FW_GLOBAL_ALLOW_OR_OB
-A FW_FW_GLOBAL_ALLOW_OR -m set --match-set monitored_net_set dst,dst -j FW_FW_GLOBAL_ALLOW_OR_IB
-N FW_FW_GLOBAL_ALLOW_RE
-N FW_FW_GLOBAL_ALLOW_RE_OB
-N FW_FW_GLOBAL_ALLOW_RE_IB
-A FW_FIREWALL_GLOBAL_ALLOW -m conntrack --ctdir REPLY -j FW_FW_GLOBAL_ALLOW_RE
-A FW_FW_GLOBAL_ALLOW_RE -m set --match-set monitored_net_set src,src -j FW_FW_GLOBAL_ALLOW_RE_IB
-A FW_FW_GLOBAL_ALLOW_RE -m set --match-set monitored_net_set dst,dst -j FW_FW_GLOBAL_ALLOW_RE_OB
# inbound
-A FW_FW_GLOBAL_ALLOW_OR_IB -m set --match-set allow_ib_ip_set src -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_RE_IB -m set --match-set allow_ib_ip_set dst -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_OR_IB -m set --match-set allow_ib_domain_set src -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_RE_IB -m set --match-set allow_ib_domain_set dst -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_OR_IB -m set --match-set allow_ib_net_set src -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_RE_IB -m set --match-set allow_ib_net_set dst -j FW_ACCEPT
# outbound
-A FW_FW_GLOBAL_ALLOW_RE_OB -m set --match-set allow_ob_ip_set src -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_OR_OB -m set --match-set allow_ob_ip_set dst -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_RE_OB -m set --match-set allow_ob_domain_set src -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_OR_OB -m set --match-set allow_ob_domain_set dst -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_RE_OB -m set --match-set allow_ob_net_set src -j FW_ACCEPT
-A FW_FW_GLOBAL_ALLOW_OR_OB -m set --match-set allow_ob_net_set dst -j FW_ACCEPT

# bidirection
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_ip_set src -m set --match-set monitored_net_set dst,dst -j FW_DROP
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_ip_set dst -m set --match-set monitored_net_set src,src -j FW_DROP
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_domain_set src -m set --match-set monitored_net_set dst,dst -j FW_DROP
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_domain_set dst -m set --match-set monitored_net_set src,src -j FW_DROP
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_net_set src -m set --match-set monitored_net_set dst,dst -j FW_DROP
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_net_set dst -m set --match-set monitored_net_set src,src -j FW_DROP
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_conn_set dst,dst,src -m set --match-set monitored_net_set dst,dst -j FW_DROP
-A FW_FIREWALL_GLOBAL_BLOCK -m set --match-set block_conn_set src,src,dst -m set --match-set monitored_net_set src,src -j FW_DROP

-N FW_FW_GLOBAL_BLOCK_OR
-N FW_FW_GLOBAL_BLOCK_OR_OB
-N FW_FW_GLOBAL_BLOCK_OR_IB
-A FW_FIREWALL_GLOBAL_BLOCK -m conntrack --ctdir ORIGINAL -j FW_FW_GLOBAL_BLOCK_OR
-A FW_FW_GLOBAL_BLOCK_OR -m set --match-set monitored_net_set src,src -j FW_FW_GLOBAL_BLOCK_OR_OB
-A FW_FW_GLOBAL_BLOCK_OR -m set --match-set monitored_net_set dst,dst -j FW_FW_GLOBAL_BLOCK_OR_IB
-N FW_FW_GLOBAL_BLOCK_RE
-N FW_FW_GLOBAL_BLOCK_RE_OB
-N FW_FW_GLOBAL_BLOCK_RE_IB
-A FW_FIREWALL_GLOBAL_BLOCK -m conntrack --ctdir REPLY -j FW_FW_GLOBAL_BLOCK_RE
-A FW_FW_GLOBAL_BLOCK_RE -m set --match-set monitored_net_set src,src -j FW_FW_GLOBAL_BLOCK_RE_IB
-A FW_FW_GLOBAL_BLOCK_RE -m set --match-set monitored_net_set dst,dst -j FW_FW_GLOBAL_BLOCK_RE_OB
# inbound
-A FW_FW_GLOBAL_BLOCK_OR_IB -m set --match-set block_ib_ip_set src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_RE_IB -m set --match-set block_ib_ip_set dst -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_OR_IB -m set --match-set block_ib_domain_set src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_RE_IB -m set --match-set block_ib_domain_set dst -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_OR_IB -m set --match-set block_ib_net_set src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_RE_IB -m set --match-set block_ib_net_set dst -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_OR_IB -m set --match-set block_ib_conn_set dst,dst,src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_RE_IB -m set --match-set block_ib_conn_set src,src,dst -j FW_DROP
# outbound
-A FW_FW_GLOBAL_BLOCK_RE_OB -m set --match-set block_ob_ip_set src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_OR_OB -m set --match-set block_ob_ip_set dst -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_RE_OB -m set --match-set block_ob_domain_set src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_OR_OB -m set --match-set block_ob_domain_set dst -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_RE_OB -m set --match-set block_ob_net_set src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_OR_OB -m set --match-set block_ob_net_set dst -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_RE_OB -m set --match-set block_ob_conn_set dst,dst,src -j FW_DROP
-A FW_FW_GLOBAL_BLOCK_OR_OB -m set --match-set block_ob_conn_set src,src,dst -j FW_DROP

# initialize firewall low priority chain
-N FW_FIREWALL_LO
-A FW_FORWARD -j FW_FIREWALL_LO
# device low priority block/allow chains
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_ALLOW_LO
-N FW_DAP_DEV_ALLOW_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_DEV_ALLOW_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_BLOCK_LO
-N FW_DAP_DEV_BLOCK_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_DEV_BLOCK_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_DROP
# device group low priority block/allow chains
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_G_ALLOW_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_DEV_G_ALLOW_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_DEV_G_BLOCK_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_DEV_G_BLOCK_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_DROP
# network low priority block/allow chains
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_ALLOW_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_NET_ALLOW_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_BLOCK_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_NET_BLOCK_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_DROP
# network group low priority block/allow chains
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_G_ALLOW_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_NET_G_ALLOW_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_NET_G_BLOCK_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_NET_G_BLOCK_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_DROP
# global low priority block/allow chains
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_GLOBAL_ALLOW_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_GLOBAL_ALLOW_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_ACCEPT
-A FW_FIREWALL_LO -j MARK --set-xmark 0x0/0xffff
-N FW_FIREWALL_GLOBAL_BLOCK_LO
-A FW_FIREWALL_LO -j FW_FIREWALL_GLOBAL_BLOCK_LO
-A FW_FIREWALL_LO -m mark ! --mark 0x0/0xffff -j FW_DROP

EOF

{
echo '*filter'
cat "$filter_file"

cat << EOF
# accept packet to DHCP client, sometimes the reply is a unicast packet and will not be considered as a reply packet of the original broadcast packet by conntrack module
-A FW_INPUT_ACCEPT -p udp --dport 68 --sport 67:68 -j ACCEPT
-A FW_INPUT_ACCEPT -p tcp --dport 68 --sport 67:68 -j ACCEPT

# fwapc's control port tells APs apart by source IP, so only from wg_ap; its pairing port only from the
# Ethernet networks APs and switches pair on, each returned by its NetworkProfile
-A FW_INPUT_FWAPC_PAIRING -j DROP
-A FW_INPUT_DROP -p udp --dport 8838 ! -i wg_ap -j DROP
-A FW_INPUT_DROP -p udp --dport 8839 -j FW_INPUT_FWAPC_PAIRING

# drop packet that already marked as DROP
-A FW_FORWARD_FASTPATH -m connmark --mark 0x200/0x200 -j FW_PLAIN_DROP
-A FW_FORWARD_FASTPATH -p icmp -m connbytes --connbytes 2 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -j ACCEPT
# accept non-HTTP/HTTPS tcp/udp packets that belongs to an accepted flow, skip the first 6 packets
-A FW_FORWARD_FASTPATH -p udp -m udp ! --dport 443 -m connbytes --connbytes 7 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -j ACCEPT
-A FW_FORWARD_FASTPATH -p tcp -m tcp ! --dport 443 -m tcp ! --dport 80 -m connbytes --connbytes 7 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -j ACCEPT
# for non-tcp/udp or tcp/udp HTTP/HTTPS packets, high percentage to bypass firewall rules if the packet belongs to an accepted flow
-A FW_FORWARD_FASTPATH -m connbytes --connbytes 7 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -m statistic --mode random --probability ${FW_PROBABILITY} -j ACCEPT

EOF
} > "$iptables_file"

# remove ULA accept rule from iptables file
sed -i '/^-N FW_ULA_LOCAL_ONLY/d' "$iptables_file"
sed -i '/^-A FW_ULA_LOCAL_ONLY -j FW_ACCEPT_DEFAULT/d' "$iptables_file"
sed -i '/^-A FW_FORWARD -s fc00::\/7 -m set ! --match-set monitored_net_set src,src -m set --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -j FW_ULA_LOCAL_ONLY/d' "$iptables_file"
sed -i '/^-A FW_FORWARD -d fc00::\/7 -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir REPLY -j FW_ULA_LOCAL_ONLY/d' "$iptables_file"

{
echo '*filter'

# replace v4 sets later
cat "$filter_file"

cat << EOF
# accept traffic to DHCPv6 client, sometimes the reply is a unicast packet and will not be considered as a reply packet of the original broadcast packet by conntrack module
-A FW_INPUT_ACCEPT -p udp --dport 546 --sport 546:547 -j ACCEPT
-A FW_INPUT_ACCEPT -p tcp --dport 546 --sport 546:547 -j ACCEPT
# accept neighbor discovery packets
-A FW_INPUT_ACCEPT -p icmpv6 --icmpv6-type neighbour-solicitation -j ACCEPT
-A FW_INPUT_ACCEPT -p icmpv6 --icmpv6-type neighbour-advertisement -j ACCEPT
-A FW_INPUT_ACCEPT -p icmpv6 --icmpv6-type router-advertisement -j ACCEPT

# drop packet that already marked as DROP
-A FW_FORWARD_FASTPATH -m connmark --mark 0x200/0x200 -j FW_PLAIN_DROP
-A FW_FORWARD_FASTPATH -p icmpv6 -m connbytes --connbytes 2 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -j ACCEPT
# accept non-HTTP/HTTPS tcp/udp packets that belongs to an accepted flow, skip the first 6 packets
-A FW_FORWARD_FASTPATH -p udp -m udp ! --dport 443 -m connbytes --connbytes 7 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -j ACCEPT
-A FW_FORWARD_FASTPATH -p tcp -m tcp ! --dport 443 -m tcp ! --dport 80 -m connbytes --connbytes 7 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -j ACCEPT
# for non-tcp/udp or tcp/udp HTTP/HTTPS packets, high percentage to bypass firewall rules if the packet belongs to an accepted flow
-A FW_FORWARD_FASTPATH -m connbytes --connbytes 7 --connbytes-mode packets --connbytes-dir original -m connmark --mark 0x80000000/0x80000000 -m statistic --mode random --probability ${FW_PROBABILITY} -j ACCEPT

EOF
} > "$ip6tables_file"

# replace v4 sets with v6
# keep monitored_net_set as it has both v4 & v6
sed -i -E -e 's/monitored_net_set/PLACEHOLDER/g' \
          -e 's/_(ip|domain|net|conn)_set/_\1_set6/g' \
          -e 's/PLACEHOLDER/monitored_net_set/g' "$ip6tables_file"

# replace icmp-port-unreachable with icmp6-port-unreachable
sed -i 's/icmp-port-unreachable/icmp6-port-unreachable/g' "$ip6tables_file"

# remove broadcast accept rule from ip6tables file
sed -i '/^-A FW_FORWARD -m addrtype --dst-type BROADCAST -j FW_ACCEPT_DEFAULT/d' "$ip6tables_file"

if [[ $XT_TLS_SUPPORTED == "yes" ]]; then
# these sets are not ipset and contain only domain names, use same set for both v4 & v6
# check /proc/net/xt_tls/hostset/sec_block_domain_set
cat << EOF >> "$iptables_file"
-A FW_FIREWALL_GLOBAL_BLOCK_HI -p tcp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m tls --tls-hostset sec_block_domain_set -j FW_SEC_TLS_DROP
-A FW_FIREWALL_GLOBAL_ALLOW -p tcp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m tls --tls-hostset allow_domain_set -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_BLOCK -p tcp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m tls --tls-hostset block_domain_set -j FW_TLS_DROP
EOF

cat << EOF >> "$ip6tables_file"
-A FW_FIREWALL_GLOBAL_BLOCK_HI -p tcp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m tls --tls-hostset sec_block_domain_set -j FW_SEC_TLS_DROP
-A FW_FIREWALL_GLOBAL_ALLOW -p tcp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m tls --tls-hostset allow_domain_set -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_BLOCK -p tcp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m tls --tls-hostset block_domain_set -j FW_TLS_DROP
EOF
fi

local should_disable
should_disable=$(redis-cli --raw get kernel_crash_info 2>/dev/null | jq -r '.shouldDisableUdpTls // false' 2>/dev/null)

if [[ $XT_UDP_TLS_SUPPORTED == "yes" && ${should_disable} != "true" ]]; then
cat << EOF >> "$iptables_file"
-A FW_FIREWALL_GLOBAL_BLOCK_HI -p udp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m udp_tls --tls-hostset sec_block_domain_set -j FW_SEC_TLS_DROP
-A FW_FIREWALL_GLOBAL_ALLOW -p udp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m udp_tls --tls-hostset allow_domain_set -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_BLOCK -p udp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m udp_tls --tls-hostset block_domain_set -j FW_TLS_DROP
EOF

cat << EOF >> "$ip6tables_file"
-A FW_FIREWALL_GLOBAL_BLOCK_HI -p udp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m udp_tls --tls-hostset sec_block_domain_set -j FW_SEC_TLS_DROP
-A FW_FIREWALL_GLOBAL_ALLOW -p udp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m udp_tls --tls-hostset allow_domain_set -j FW_ACCEPT
-A FW_FIREWALL_GLOBAL_BLOCK -p udp -m set --match-set monitored_net_set src,src -m set ! --match-set monitored_net_set dst,dst -m conntrack --ctdir ORIGINAL -m udp_tls --tls-hostset block_domain_set -j FW_TLS_DROP
EOF
fi


# servers zssids blocked for a device, the set is named per family so it stays out of the v6 renaming above
cat << EOF >> "$iptables_file"
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set zssids_block_set dst,dst,src -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set zssids_block_set src,src,dst -j FW_SEC_DROP
EOF

cat << EOF >> "$ip6tables_file"
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set zssids_block_set6 dst,dst,src -j FW_SEC_DROP
-A FW_FIREWALL_GLOBAL_BLOCK_HI -m set --match-set zssids_block_set6 src,src,dst -j FW_SEC_DROP
EOF

echo 'COMMIT' >> "$iptables_file"
echo 'COMMIT' >> "$ip6tables_file"
}



# ============= mangle =============
route_file=${FIREWALLA_HIDDEN}/run/iptables/route

create_route_chains() {
{
cat << EOF
# route chain
-N FW_RT

# route prefilter
-N FW_RT_FILTER

# only for outbound traffic marking
-A FW_PREROUTING -m set --match-set c_lan_set src,src -m conntrack --ctdir ORIGINAL -j FW_RT_FILTER

# filter out multicast, broadcast and non-DNS local packet,
-A FW_RT_FILTER -m pkttype --pkt-type broadcast -j RETURN
-A FW_RT_FILTER -m pkttype --pkt-type multicast -j RETURN
-A FW_RT_FILTER -p udp -m udp --dport 53 -m addrtype --dst-type LOCAL -j FW_RT
-A FW_RT_FILTER -p tcp -m tcp --dport 53 -m addrtype --dst-type LOCAL -j FW_RT
-A FW_RT_FILTER -m addrtype --dst-type LOCAL -j RETURN
-A FW_RT_FILTER -m addrtype --dst-type MULTICAST -j RETURN
-A FW_RT_FILTER -j FW_RT

-N FW_POSTROUTING
-A FW_POSTROUTING -j CONNMARK --restore-mark --mask 0x3FFF0000

-N FW_POSTROUTING_DSCP_OVERRIDE

EOF

for tag in "DEVICE" "TAG_DEVICE" "NETWORK" "TAG_NETWORK" "GLOBAL"; do
  echo "# $tag route chain"
  echo "-N FW_RT_$tag"
  for pri in {1..5}; do
    cat << EOF
-N FW_SRT_${tag}_$pri
-A FW_RT_${tag} -j FW_SRT_${tag}_$pri
-A FW_RT_${tag} -m mark ! --mark 0x0/0xffff -j RETURN
-N FW_RT_${tag}_$pri
-A FW_RT_${tag} -j FW_RT_${tag}_$pri
EOF
    if [[ $pri -ne 5 ]]; then
      echo "-A FW_RT_${tag} -m mark ! --mark 0x0/0xffff -j RETURN"
    fi
  done
  echo "-A FW_RT -j FW_RT_$tag"
  if [[ $tag != "GLOBAL" ]]; then
    echo "-A FW_RT -m mark ! --mark 0x0/0xffff -j RETURN"
  fi
done

echo ""
} > "$route_file"
}

qos_file=${FIREWALLA_HIDDEN}/run/iptables/qos

create_qos_chains() {
{
cat << EOF
# do not repeatedly traverse the FW_FORWARD chain in mangle table if the connection is already established before
-A FW_FORWARD -m connbytes --connbytes 7 --connbytes-dir original --connbytes-mode packets -m statistic --mode random --probability $FW_QOS_PROBABILITY -j RETURN

# qos chain for App Disturb feature which is not controlled by FW_QOS_SWITCH
-N FW_DISTURB_QOS
-A FW_FORWARD -j FW_DISTURB_QOS
# bypass disturb chain for acl off devices/networks
-A FW_DISTURB_QOS -m set --match-set acl_off_set src,src -j CONNMARK --set-xmark 0x0/0x40000000
-A FW_DISTURB_QOS -m set --match-set acl_off_set dst,dst -j CONNMARK --set-xmark 0x0/0x40000000
-A FW_DISTURB_QOS -m set --match-set acl_off_set src,src -j RETURN
-A FW_DISTURB_QOS -m set --match-set acl_off_set dst,dst -j RETURN
-N FW_DISTURB_QOS_GLOBAL
-A FW_DISTURB_QOS -j FW_DISTURB_QOS_GLOBAL
-N FW_DISTURB_QOS_NET_G
-A FW_DISTURB_QOS -j FW_DISTURB_QOS_NET_G
-N FW_DISTURB_QOS_NET
-A FW_DISTURB_QOS -j FW_DISTURB_QOS_NET
-N FW_DISTURB_QOS_DEV_G
-A FW_DISTURB_QOS -j FW_DISTURB_QOS_DEV_G
-N FW_DISTURB_QOS_DEV
-A FW_DISTURB_QOS -j FW_DISTURB_QOS_DEV

-N FW_DISTURB_LOG
-A FW_DISTURB_QOS -m connmark --mark 0x40000000/0x40000000 -m conntrack --ctdir ORIGINAL -m connbytes --connbytes 2:10 --connbytes-mode packets --connbytes-dir original -m hashlimit --hashlimit-upto 1/second --hashlimit-mode srcip,dstip,dstport --hashlimit-name fw_disturb -j FW_DISTURB_LOG


-N FW_QOS_SWITCH
-A FW_FORWARD -m connmark --mark 0x0/0x40000000 -j FW_QOS_SWITCH
# bit 16 - 29 in connmark indicates if packet should be mirrored to ifb device in tc filter.
# the packet will be mirrored to ifb only if these bits are non-zero
-A FW_QOS_SWITCH -m set --match-set qos_off_set src,src -j CONNMARK --set-xmark 0x00000000/0x3fff0000
-A FW_QOS_SWITCH -m set --match-set qos_off_set dst,dst -j CONNMARK --set-xmark 0x00000000/0x3fff0000
# disable local to local qos
-A FW_QOS_SWITCH -m set --match-set c_lan_set src,src -m set --match-set c_lan_set dst,dst -j CONNMARK --set-xmark 0x00000000/0x3fff0000
-A FW_QOS_SWITCH -m set --match-set c_lan_set src,src -m set --match-set c_lan_set dst,dst -j RETURN

-N FW_QOS
-A FW_QOS_SWITCH -m set ! --match-set qos_off_set src,src -m set ! --match-set qos_off_set dst,dst -j FW_QOS

-N FW_QOS_GLOBAL_FALLBACK
-A FW_QOS -j FW_QOS_GLOBAL_FALLBACK

-N FW_QOS_AUTO
-A FW_QOS -j FW_QOS_AUTO

# look into the first reply packet, it should contain both upload and download QoS conntrack mark.
-N FW_QOS_LOG
# tentatively disable qos iptables log as it is not used for now
# -A FW_FORWARD -m connmark ! --mark 0x00000000/0x3fff0000 -m conntrack --ctdir REPLY -m connbytes --connbytes 1:1 --connbytes-dir reply --connbytes-mode packets -m hashlimit --hashlimit-upto 100/second --hashlimit-mode srcip --hashlimit-name fw_qos -j FW_QOS_LOG

EOF

for tag in "GLOBAL" "NET_G" "NET" "DEV_G" "DEV"; do
  cat << EOF
# $tag qos connmark chain
-N FW_QOS_$tag
-A FW_QOS -j FW_QOS_$tag
EOF
  # an OW chain holds the rules bound to one WAN (owanUUID); it follows its plain sibling so they win there
  for pri in {5..1}; do
    cat << EOF
-N FW_QOS_${tag}_$pri
-A FW_QOS_${tag} -j FW_QOS_${tag}_$pri
-N FW_QOS_OW_${tag}_$pri
-A FW_QOS_${tag} -j FW_QOS_OW_${tag}_$pri
EOF
  done
done

echo ""
} > "$qos_file"
}

create_tc_rules() {
  # ifb module is for QoS
  if [[ $IFB_SUPPORTED == "yes" ]]; then
    modprobe ifb &> /dev/null || true
    # Kernel 6.6+ loads ifb but no longer auto-creates ifb0/ifb1; create them explicitly.
    if ! ip link show dev ifb0 &>/dev/null; then
      ip link add ifb0 type ifb &>/dev/null || true
    fi
    if ! ip link show dev ifb1 &>/dev/null; then
      ip link add ifb1 type ifb &>/dev/null || true
    fi
    ip link set ifb0 up &>/dev/null || true
    ip link set ifb1 up &>/dev/null || true
  else
    rmmod ifb &> /dev/null || true
  fi

  if ip link show dev ifb0; then
    tc filter delete dev ifb0 &> /dev/null || true
    tc qdisc delete dev ifb0 root &> /dev/null || true
    ip link set ifb0 up
    tc qdisc add dev ifb0 root handle 1: htb default 0x1002
    tc class add dev ifb0 parent 1: classid 1:1 htb rate 10240Mbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # default to 10G will be replaced later
    tc class add dev ifb0 parent 1:1 classid 1:0x1001 htb prio 2 rate 200kbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # htb class for high priority no rate limit rules
    tc class add dev ifb0 parent 1:1 classid 1:0x1002 htb prio 4 rate 200kbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # htb class for default priority no rate limit rules
    tc class add dev ifb0 parent 1:1 classid 1:0x1003 htb prio 6 rate 200kbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # htb class for low priority no rate limit rules
  fi

  if ip link show dev ifb1; then
    tc filter delete dev ifb1 &> /dev/null || true
    tc qdisc delete dev ifb1 root &> /dev/null || true
    ip link set ifb1 up
    tc qdisc add dev ifb1 root handle 1: htb default 0x1002
    tc class add dev ifb1 parent 1: classid 1:1 htb rate 10240Mbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # default to 10G will be replaced later
    tc class add dev ifb1 parent 1:1 classid 1:0x1001 htb prio 2 rate 200kbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # htb class for high priority no rate limit rules
    tc class add dev ifb1 parent 1:1 classid 1:0x1002 htb prio 4 rate 200kbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # htb class for default priority no rate limit rules
    tc class add dev ifb1 parent 1:1 classid 1:0x1003 htb prio 6 rate 200kbit ceil 10240Mbit burst 15360kbit cburst 15360kbit quantum 60000 # htb class for low priority no rate limit rules
  fi
}

# Jumps from a builtin chain into an FW_ chain. They can't be carried in the .script
# skeleton: that is applied with --noflush, which never flushes a builtin chain, so a
# hook in the file would be appended again on every run. Order within a group matters --
# accept before drop, forward before the bare-ACCEPT default -- so a group is reconciled
# as a whole, and the whole reconciliation goes out as one restore rather than as -D/-A
# pairs that would leave the chain unhooked in between.
FW_OUTPUT_HOOKS="FW_OUTPUT"
[[ -e /.dockerenv ]] && FW_OUTPUT_HOOKS="FW_OUTPUT FW_BLOCK"

FW_HOOKS=(
  "filter INPUT       -A FW_INPUT_ACCEPT FW_INPUT_DROP"
  "filter FORWARD     -A FW_FORWARD FW_ACCEPT_DEFAULT"
  "filter OUTPUT      -A $FW_OUTPUT_HOOKS"
  "mangle PREROUTING  -I FW_PREROUTING"
  "mangle OUTPUT      -I FW_OUTPUT"
  "mangle FORWARD     -I FW_FORWARD"
  "mangle POSTROUTING -A FW_POSTROUTING"
  "nat    PREROUTING  -A FW_PREROUTING"
  "nat    POSTROUTING -I FW_POSTROUTING"
)

# restore lines that make $parent hold exactly these hooks, empty if it already does
fw_hook_lines() {
  local ipt=$1 table=$2 parent=$3 op=$4; shift 4
  local rules current chain

  rules=$("$ipt" -w -t "$table" -S "$parent" | tail -n +2)
  current=$(echo "$rules" | sed -n "s/^-A $parent -j \(FW_[A-Za-z0-9_]*\)$/\1/p" |
    grep -xF -- "$(printf '%s\n' "$@")" | tr '\n' ' ')

  # -A only needs the group in order, -I must also be the chain's first rule
  if [[ $current == "$* " ]]; then
    [[ $op == -A || $(echo "$rules" | head -1) == "-A $parent -j $1" ]] && return
  fi

  for chain in $current; do echo "-D $parent -j $chain"; done
  for chain in "$@";      do echo "$op $parent -j $chain"; done
}

install_fw_hooks() {
  local ipt spec table parent op chains chain body file

  for ipt in iptables ip6tables; do
    # -N can't go in the payload: it fails on an existing chain, and ':CHAIN' would
    # flush one. Creating a chain is additive, so there is no window here.
    for spec in "${FW_HOOKS[@]}"; do
      read -r table parent op chains <<< "$spec"
      for chain in $chains; do
        "$ipt" -w -t "$table" -N "$chain" &>/dev/null || true
      done
    done

    file=${FIREWALLA_HIDDEN}/run/iptables/${ipt}_hooks
    for table in filter mangle nat; do
      body=$(for spec in "${FW_HOOKS[@]}"; do
        [[ $spec == "$table "* ]] && fw_hook_lines "$ipt" $spec
      done)
      [[ -n $body ]] && printf '*%s\n%s\nCOMMIT\n' "$table" "$body"
    done > "$file"

    if [[ -s $file ]]; then
      "$ipt"-restore --noflush "$file" || echo "failed to install $ipt hooks, see $file"
    fi
  done
}

# `-N CHAIN` fails on an already existing chain and aborts the whole table, so the
# generated files must declare chains the iptables-save way. `:CHAIN - [0:0]` creates
# the chain when missing and flushes it when present, which is what we want in both
# the standalone `iptables-restore --noflush` path and in IptablesControl.
normalize_chain_declarations() {
  sed -i -E 's/^-N (FW_[^ ]+)$/:\1 - [0:0]/' "$@"
}

ipset_destroy_file="${FIREWALLA_HIDDEN}/run/iptables/ipset_destroy"
