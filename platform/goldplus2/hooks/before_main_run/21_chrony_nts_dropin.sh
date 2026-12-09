#!/bin/bash

# make the system chrony read the conf rendered by chrony_nts.sh
/home/pi/firewalla/scripts/chrony_nts.sh dropin

exit 0
