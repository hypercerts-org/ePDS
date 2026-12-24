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
  if [ -z "$db_path" ] || [ "$db_path" = ':memory:' ]; then
    return 0
  fi
  case "$db_path" in
    /*) ;;
    *) db_path="${PWD%/}/$db_path" ;;
  esac

  found=
  for suffix in '' '-wal' '-shm' '-journal'; do
    if [ -e "$db_path$suffix" ] || [ -L "$db_path$suffix" ]; then
      found=1
      break
    fi
  done
  [ -n "$found" ] || return 0

  # Resolve the parent directory with realpath and require it to be the exact
  # canonical path under the trusted /data volume. This rejects symlinked
  # parents and unresolved `.` or `..` segments that could escape /data.
  db_dir="$(dirname "$db_path")"
  db_name="$(basename "$db_path")"
  resolved_dir="$(realpath "$db_dir" 2>/dev/null)" || {
    echo "Refusing to repair ownership: could not resolve database directory for $db_path. Check PDS_DATA_DIRECTORY and PDS_*_DB_LOCATION, and remove broken paths or symlinks before restarting." >&2
    return 1
  }
  if [ "$resolved_dir" != "$db_dir" ]; then
    echo "Refusing to repair ownership through an unresolved or symlinked database directory: $db_dir resolves to $resolved_dir. Use a canonical path under /data and remove symlinks before restarting." >&2
    return 1
  fi
  case "$resolved_dir" in
    /data | /data/*) ;;
    *)
      echo "Refusing to repair ownership outside /data: $db_path resolves to $resolved_dir. Keep database paths under /data." >&2
      return 1
      ;;
  esac

  for suffix in '' '-wal' '-shm' '-journal'; do
    db_file="$resolved_dir/$db_name$suffix"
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
