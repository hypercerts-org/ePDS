#!/bin/sh
set -e
# Ensure the data directory is owned by appuser regardless of volume mount ownership.
# This runs as root before dropping to appuser via su-exec.
mkdir -p /data
chown appuser:appuser /data

# Refuse paths whose parent directory (or any ancestor) is a symlink.
# chown -h protects only the final component; a symlinked parent could
# otherwise redirect root's chown outside the intended data directory.
has_symlink_parent() {
  sym_path="$1"
  case "$sym_path" in
    /*) sym_abs="$sym_path" ;;
    *) sym_abs="${PWD%/}/$sym_path" ;;
  esac
  sym_parent="${sym_abs%/*}"
  [ -n "$sym_parent" ] || return 1
  sym_rest="${sym_parent#/}"
  sym_prefix=""
  while [ -n "$sym_rest" ]; do
    case "$sym_rest" in
      */*) sym_component="${sym_rest%%/*}"; sym_rest="${sym_rest#*/}" ;;
      *) sym_component="$sym_rest"; sym_rest="" ;;
    esac
    if [ -n "$sym_component" ] && [ "$sym_component" != '.' ]; then
      sym_prefix="$sym_prefix/$sym_component"
      if [ -L "$sym_prefix" ]; then
        return 0
      fi
    fi
  done
  return 1
}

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
  if has_symlink_parent "$db_path"; then
    echo "Refusing to repair ownership through a symlinked parent directory: $db_path. Check PDS_DATA_DIRECTORY and the PDS_*_DB_LOCATION variables, and remove the symlink before restarting." >&2
    return 1
  fi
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
