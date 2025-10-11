#!/bin/sh
set -eu
service="$1"
shift
case "$service" in
  gateway)
    export DATABASE_URL="postgresql://shield:$(cat /run/keys/db)@db:5432/shield"
    export GATEWAY_JWT_SECRET="$(cat /run/keys/signing)"
    export ADMIN_PASSWORD="$(cat /run/keys/admin)"
    export REDIS_URL="redis://:$(cat /run/redis/password)@redis:6379"
    ;;
  store)
    export DATABASE_URL="postgresql://storefront:$(cat /run/keys/db)@db:5432/storefront"
    export STORE_JWT_SECRET="$(cat /run/keys/signing)"
    ;;
  *) exit 64 ;;
esac
exec "$@"
