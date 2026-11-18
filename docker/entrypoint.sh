#!/bin/sh
# Root only long enough to make the data volume writable, then drop to mirage.
set -eu
mkdir -p /var/lib/mirage
chown mirage:mirage /var/lib/mirage
exec runuser -u mirage -- "$@"
