#!/bin/bash
# Which openvpn binary to run, shared by the openvpn server and the vpn clients.

FW_OVPN_ASSET=/home/pi/.firewalla/run/assets/openvpn
FW_OVPN_SYSTEM=/usr/sbin/openvpn

# Print the static openvpn from assets when it runs, else the distro one.
fw_openvpn_bin() {
  # --version exits 1, so check its output
  if [[ -x $FW_OVPN_ASSET ]] && "$FW_OVPN_ASSET" --version 2>/dev/null | head -1 | grep -q '^OpenVPN 2\.'; then
    echo "$FW_OVPN_ASSET"
  else
    echo "$FW_OVPN_SYSTEM"
  fi
}

# Print a config's options one per line the way openvpn reads them: a leading UTF-8 BOM and CR
# dropped, comments (a token that starts with # or ;), quotes and a leading "--" dropped, the
# option name lowercased, "setenv opt X" read as X, inline blocks skipped except <connection>,
# whose options count, and <secret>, which is static key mode. Files pulled in with "config" are
# not read; a profile whose options sit there still runs on static, with the fallback on a failed start.
fw_ovpn_conf_lines() {
  awk '
    NR == 1 { sub(/^\357\273\277/, "") }
    { gsub(/\r/, "") }
    /^[ \t]*<\/?[A-Za-z0-9-]+>[ \t]*$/ {
      tag = tolower($0); gsub(/[ \t<>]/, "", tag)
      if (tag == "connection" || tag == "/connection") next
      if (substr(tag, 1, 1) == "/") { inblock = 0; next }
      inblock = 1
      if (tag == "secret") print "secret"
      next
    }
    inblock { next }
    {
      sub(/^[ \t]+/, ""); sub(/(^|[ \t])[#;].*$/, ""); gsub(/["\047]/, "")
      if ($0 == "") next
      sub(/^--/, ""); $1 = tolower($1)
      if ($1 == "setenv" && tolower($2) == "opt") {
        $1 = ""; $2 = ""; sub(/^[ \t]+/, ""); sub(/^--/, ""); $1 = tolower($1)
        if ($0 == "") next
      }
      print
    }' "$1"
}

# Print, one per line, the arguments that keep a config's --cipher working the way the distro
# 2.4 / 2.5 did: without an explicit --data-ciphers-fallback, 2.5 added the cipher to the
# negotiable ciphers and fell back to it with peers that cannot negotiate; 2.6+ ignores it. An
# explicit cipher list keeps its order and the cipher goes last.
fw_ovpn_cipher_compat_args() {
  fw_ovpn_conf_lines "$1" | awk '
    $1 == "cipher" { c = $2 }
    $1 == "data-ciphers" || $1 == "ncp-ciphers" { l = $2 }
    $1 == "data-ciphers-fallback" { f = 1 }
    END {
      if (c == "" || f) exit
      if (l == "") l = "DEFAULT"
      n = split(toupper(l), a, ":")
      for (i = 1; i <= n; i++) if (a[i] == toupper(c)) listed = 1
      if (!listed) l = l ":" c
      print "--data-ciphers"; print l
      print "--data-ciphers-fallback"; print c
    }'
}
