#!/bin/sh
set -e
# Ensure the data directory is owned by appuser regardless of volume mount ownership.
# This runs as root before dropping to appuser via su-exec.
mkdir -p /data
chown appuser:appuser /data

# Repair ownership of the auth SQLite database and its sidecars. A root shell
# or volume restore can leave these root-owned, and SQLite needs write access
# to open the database read-write. Do not walk the full data volume: the
# pds-core volume holds hundreds of GB of blobs.
if [ -n "${DB_LOCATION:-}" ] && [ "$DB_LOCATION" != ":memory:" ]; then
  for db_file in "$DB_LOCATION" "$DB_LOCATION-wal" "$DB_LOCATION-shm" "$DB_LOCATION-journal"; do
    if [ -e "$db_file" ]; then
      chown appuser:appuser "$db_file"
    fi
  done
fi

exec su-exec appuser "$@"
