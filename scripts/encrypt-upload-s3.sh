#!/bin/bash

# $1: filename
# $2: password
# $3: url
# $4: fullcontrol

PASSWORD=${SENDLOG_PASSWORD:-$2}
URL=${SENDLOG_URL:-$3}

STAGE=/home/pi/tmp/sendlog

cleanup() {
  rm -rf -- "$STAGE" 2>/dev/null || sudo -n rm -rf -- "$STAGE"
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
cleanup
mkdir -m 700 "$STAGE" || fail "cannot create staging directory"

FIREWALLA_TMP="$STAGE" /home/pi/firewalla/scripts/techsupport short 10
[[ -s "$STAGE/support.tar.gz" ]] || fail "techsupport did not produce a bundle"
gzip -t "$STAGE/support.tar.gz" 2>/dev/null || fail "techsupport bundle is incomplete"

if ! command -v gpg >/dev/null; then
  # newer platform images ship without gnupg; this writes the same OpenPGP format
  PASSPHRASE="$PASSWORD" /home/pi/firewalla/bin/node /home/pi/firewalla/scripts/pgp_encrypt.js "$STAGE/support.tar.gz" "$STAGE/support.tar.gz.gpg"
elif [[ $(gpg --version | head -n 1 | awk '{print $3}' | awk -F. '{print $1}') == "1" ]]; then
  gpg --passphrase "$PASSWORD" --symmetric --cipher-algo AES256 "$STAGE/support.tar.gz"
else
  echo "$PASSWORD" | gpg --batch --yes --passphrase-fd 0 --symmetric --cipher-algo AES256 "$STAGE/support.tar.gz"
fi
gpg_rc=$?
[[ $gpg_rc -eq 0 && -s "$STAGE/support.tar.gz.gpg" ]] || fail "gpg failed with code $gpg_rc"

mv "$STAGE/support.tar.gz.gpg" "$STAGE/$1" || fail "cannot move encrypted bundle"
[[ -s "$STAGE/$1" ]] || fail "encrypted bundle is missing"

if [ -z "$4" ]
   then 
       curl -sS --fail --upload-file "$STAGE/$1" "$URL"
   else 
       curl -sS --fail --upload-file "$STAGE/$1" -H 'x-amz-acl: bucket-owner-full-control' "$URL"
fi
rc=$?
exit $rc
