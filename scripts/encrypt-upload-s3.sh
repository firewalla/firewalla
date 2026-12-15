#!/bin/bash

# $1: filename
# $2: password, or SENDLOG_PASSWORD in the environment
# $3: url, or SENDLOG_URL in the environment
# $4: fullcontrol

# techsupport records every command line in ps.txt, so FireApi passes these two in the environment
PASSWORD=${SENDLOG_PASSWORD:-$2}
URL=${SENDLOG_URL:-$3}

/home/pi/firewalla/scripts/techsupport short 10
if ! command -v gpg >/dev/null; then
  # newer platform images ship without gnupg; this writes the same OpenPGP format
  PASSPHRASE="$PASSWORD" /home/pi/firewalla/bin/node /home/pi/firewalla/scripts/pgp_encrypt.js /home/pi/tmp/support.tar.gz /home/pi/tmp/support.tar.gz.gpg
elif [[ $(gpg --version | head -n 1 | awk '{print $3}' | awk -F. '{print $1}') == "1" ]]; then
  gpg --passphrase $PASSWORD --symmetric --cipher-algo AES256 /home/pi/tmp/support.tar.gz
else
  echo $PASSWORD | gpg --batch --yes --passphrase-fd 0 --symmetric --cipher-algo AES256 /home/pi/tmp/support.tar.gz
fi

mv /home/pi/tmp/support.tar.gz.gpg /home/pi/tmp/$1

if [ -z "$4" ]
   then 
       curl -sS --fail --upload-file /home/pi/tmp/$1 $URL 
   else 
       curl -sS --fail --upload-file /home/pi/tmp/$1 -H 'x-amz-acl: bucket-owner-full-control' $URL
fi
rc=$?
rm -f /home/pi/tmp/$1
exit $rc
