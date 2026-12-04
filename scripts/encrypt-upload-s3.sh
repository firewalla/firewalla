#!/bin/bash

# $1: filename
# $2: password
# $3: url
# $4: fullcontrol

STAGE=""

cleanup() {
  if [[ -n "$STAGE" && -d "$STAGE" ]]; then
    rm -rf -- "$STAGE" 2>/dev/null || sudo -n rm -rf -- "$STAGE"
  fi
}

fail() {
  echo "encrypt-upload-s3: $1" >&2
  exit 1
}

trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p /home/pi/tmp || fail "cannot create /home/pi/tmp"
STAGE=$(mktemp -d /home/pi/tmp/sendlog.XXXXXX) || fail "cannot create staging directory"

FIREWALLA_TMP="$STAGE" /home/pi/firewalla/scripts/techsupport short 10
[[ -s "$STAGE/support.tar.gz" ]] || fail "techsupport did not produce a bundle"
gzip -t "$STAGE/support.tar.gz" 2>/dev/null || fail "techsupport bundle is incomplete"

GPG_VERSION=$(gpg --version | head -n 1 | awk '{print $3}' | awk -F. '{print $1}')

if [[ $GPG_VERSION == "1" ]]; then
  gpg --passphrase "$2" --symmetric --cipher-algo AES256 "$STAGE/support.tar.gz"
else
  echo "$2" | gpg --batch --yes --passphrase-fd 0 --symmetric --cipher-algo AES256 "$STAGE/support.tar.gz"
fi
gpg_rc=$?
[[ $gpg_rc -eq 0 && -s "$STAGE/support.tar.gz.gpg" ]] || fail "gpg failed with code $gpg_rc"

mv "$STAGE/support.tar.gz.gpg" "$STAGE/$1" || fail "cannot move encrypted bundle"
[[ -s "$STAGE/$1" ]] || fail "encrypted bundle is missing"

if [ -z "$4" ]
   then 
       curl -sS --fail --upload "$STAGE/$1" "$3"
   else 
       curl -sS --fail --upload "$STAGE/$1" -H 'x-amz-acl: bucket-owner-full-control' "$3"
fi
rc=$?
exit $rc
