#!/bin/bash

# $1: filename
# $2: password
# $3: url
# $4: fullcontrol

/home/pi/firewalla/scripts/techsupport short 10
if ! command -v gpg >/dev/null; then
  # newer platform images ship without gnupg; this writes the same OpenPGP format
  PASSPHRASE="$2" /home/pi/firewalla/bin/node /home/pi/firewalla/scripts/pgp_encrypt.js /home/pi/tmp/support.tar.gz /home/pi/tmp/support.tar.gz.gpg
elif [[ $(gpg --version | head -n 1 | awk '{print $3}' | awk -F. '{print $1}') == "1" ]]; then
  gpg --passphrase $2 --symmetric --cipher-algo AES256 /home/pi/tmp/support.tar.gz
else
  echo $2 | gpg --batch --yes --passphrase-fd 0 --symmetric --cipher-algo AES256 /home/pi/tmp/support.tar.gz
fi

mv /home/pi/tmp/support.tar.gz.gpg /home/pi/tmp/$1

if [ -z "$4" ]
   then 
       curl -sS --fail --upload-file /home/pi/tmp/$1 $3 
   else 
       curl -sS --fail --upload-file /home/pi/tmp/$1 -H 'x-amz-acl: bucket-owner-full-control' $3
fi
rc=$?
rm -f /home/pi/tmp/$1
exit $rc
