#!/bin/sh
set -eu
umask 077
secret() {
  dest="$1"
  if [ ! -s "$dest" ]; then
    if [ -n "${2:-}" ]; then
      printf '%s\n' "$2" > "$dest.tmp"
    else
      od -An -v -N32 -tx1 /dev/urandom | tr -d ' \n' > "$dest.tmp"
    fi
    test -s "$dest.tmp"
    chmod 0444 "$dest.tmp"
    mv "$dest.tmp" "$dest"
  fi
}
secret /database/postgres
secret /gateway/db
secret /store/db
secret /gateway/signing
secret /store/signing
secret /gateway/admin "${ADMIN_PASSWORD:-}"
secret /redis/password
install -m 0444 /gateway/db /database/gateway
install -m 0444 /store/db /database/store
