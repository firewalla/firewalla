#!/bin/bash

# runs before FireMain at boot, after fire-time.sh has set the clock, so NTS-KE sees a sane clock
/home/pi/firewalla/scripts/chrony_nts.sh ensure

exit 0
