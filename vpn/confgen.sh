#!/bin/bash
# Generate OpenVPN server config file for specific server instance
# confgen.sh <instance_name> <dns> <server_network> <local_port>

: ${FIREWALLA_HOME:=/home/pi/firewalla}
source ${FIREWALLA_HOME}/platform/platform.sh

INSTANCE_NAME=$1
DNS=$2
: ${DNS:="8.8.8.8"}
SERVER_NETWORK=$3
: ${SERVER_NETWORK:="10.8.0.0"}
NETMASK=$4
: ${NETMASK:="255.255.255.0"}
LOCAL_PORT=$5
: ${LOCAL_PORT:="1194"}
PROTO=$6
: ${PROTO:="udp"}
DNS6=$7
: ${DNS6:="2001:4860:4860::8888"}
SERVER_IPV6_ADDR=$8
: ${SERVER_IPV6_ADDR:="fd00:1234:5678::1"}

chmod 777 -R /etc/openvpn

OPENSSL_CNF=$(get_openssl_cnf_file)
# Ensure nextUpdate in openssl crl to 3600 days
if [ -f $OPENSSL_CNF ]; then
  sudo sed -i 's/default_crl_days= [0-9]*/default_crl_days= 3600/' $OPENSSL_CNF
fi

if [ ! -s /etc/openvpn/crl.pem ]; then
  # create crl file with dummy revocation list
  cd /etc/openvpn/easy-rsa
  source ./vars
  ./pkitool dummy
  ./revoke-full dummy
  cp keys/crl.pem ../crl.pem
  cd -
fi

crl_expr=$(date -d "$(openssl crl -in /etc/openvpn/crl.pem -noout -nextupdate | cut -d= -f2)" +%s)
current_time=$(date +%s)
crl_expr_days_left=$((($crl_expr - $current_time) / 86400))
logger "CRL expiration days left: $crl_expr_days_left"

if [[ $crl_expr_days_left -lt 30 ]]; then
  # refresh crl next update time by create and revoke dummy certificate. The new crl next update time should be 3600 days later
  cd /etc/openvpn/easy-rsa
  source ./vars
  ./pkitool dummy
  ./revoke-full dummy
  cp keys/crl.pem ../crl.pem
  cd - 
fi

if [ ! -d /etc/openvpn/client_conf ]; then
  # create client config dir
  mkdir -p /etc/openvpn/client_conf
fi

cp $FIREWALLA_HOME/vpn/client_conf.txt /etc/openvpn/client_conf/DEFAULT

chmod 755 -R /etc/openvpn
chmod 644 /etc/openvpn/crl.pem
chmod 644 /etc/openvpn/client_conf/*

# Ask user for desired level of encryption
: ${ENCRYPT:="1024"}

# Write config file for server using the template .txt file. It is built aside and moved in at the
# end, so a server started meanwhile (asset update, systemd retry) never reads a half-filled one
SERVER_CONF=/etc/openvpn/$INSTANCE_NAME.conf
SERVER_CONF_TMP=$SERVER_CONF.tmp
cp $FIREWALLA_HOME/vpn/server_config.txt $SERVER_CONF_TMP
# Set DNS
sed -i "s=MY_DNS=$DNS=" $SERVER_CONF_TMP
# sed 's/MYDNS/'$DNS'/' <$FIREWALLA_HOME/vpn/server_config.txt.tmp >/etc/openvpn/server.conf
# Set server network
sed -i "s=SERVER_NETWORK=$SERVER_NETWORK=" $SERVER_CONF_TMP
# Set netmask
sed -i "s=NETMASK=$NETMASK=" $SERVER_CONF_TMP
# Set local port
sed -i "s=LOCAL_PORT=$LOCAL_PORT=" $SERVER_CONF_TMP
# Set server instance
sed -i "s/SERVER_INSTANCE/$INSTANCE_NAME/" $SERVER_CONF_TMP
# Set protocol, tcp6 or udp6, this also listens on ipv4 stack
sed -i "s/PROTO/${PROTO}6/" $SERVER_CONF_TMP
# Set DNS6
sed -i "s=IPV6_DNS=$DNS6=" $SERVER_CONF_TMP
# Set server IPv6 address
sed -i "s=SERVER_IPV6_ADDR=$SERVER_IPV6_ADDR=" $SERVER_CONF_TMP


if [ $ENCRYPT = 2048 ]; then
 sed -i 's:dh1024:dh2048:' $SERVER_CONF_TMP
elif [ $ENCRYPT = 1024 ]; then
 # OpenSSL 3.x refuses 1024-bit DH params, so use ECDHE only
 sed -i 's:^dh .*:dh none:' $SERVER_CONF_TMP
fi

# platform specific confgen
hook_after_vpn_confgen "$SERVER_CONF_TMP"
mv -f $SERVER_CONF_TMP $SERVER_CONF

logger "FIREWALLA: OpenVPN config complete @ $INSTANCE_NAME"
sync