#!/bin/bash

# tee -a for the service units: tee stops writing a file after its first failed write (e.g. a full
# /log), so restart it to reopen the file, draining the pipe meanwhile so the service never blocks
# usage: tee_log.sh <log file>

log_file=$1

until tee -a --output-error=exit "$log_file"; do
  timeout 5 cat > /dev/null
  # 124: timed out with the service still writing, retry; anything else is EOF
  [[ $? -eq 124 ]] || break
done
