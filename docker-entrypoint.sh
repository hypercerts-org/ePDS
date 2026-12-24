#!/bin/sh
set -e
# Ensure the data directory is owned by appuser regardless of volume mount ownership.
# This runs as root before dropping to appuser via su-exec.
mkdir -p /data
chown appuser:appuser /data

# Repair ownership of an SQLite database and its sidecar files. A root shell
# or volume restore can leave these root-owned, and SQLite needs write access
# to open the database read-write. Use `chown -h` and never follow symlinks:
# the data directory is writable by appuser, so a planted symlink must not
# redirect root's chown onto a root-owned file.
repair_sqlite() {
  db_path="$1"
  case "$db_path" in
    '' | ':memory:') return 0 ;;
  esac
  for db_file in "$db_path" "$db_path-wal" "$db_path-shm" "$db_path-journal"; do
    if [ -e "$db_file" ] || [ -L "$db_file" ]; then
      chown -h appuser:appuser "$db_file"
    fi
  done
}

# auth-service database configured by DB_LOCATION.
repair_sqlite "${DB_LOCATION:-}"

# pds-core SQLite databases under PDS_DATA_DIRECTORY (default /data).
# Do not walk the full data volume: it holds hundreds of GB of blobs.
pds_data_dir="${PDS_DATA_DIRECTORY:-/data}"
repair_sqlite "${PDS_ACCOUNT_DB_LOCATION:-$pds_data_dir/account.sqlite}"
repair_sqlite "${PDS_SEQUENCER_DB_LOCATION:-$pds_data_dir/sequencer.sqlite}"
repair_sqlite "${PDS_DID_CACHE_DB_LOCATION:-$pds_data_dir/did_cache.sqlite}"

exec su-exec appuser "$@"
