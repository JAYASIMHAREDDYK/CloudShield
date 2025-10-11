#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  --set gateway="$(cat /run/keys/gateway)" --set store="$(cat /run/keys/store)" <<'SQL'
CREATE ROLE shield LOGIN PASSWORD :'gateway';
CREATE ROLE storefront LOGIN PASSWORD :'store';
CREATE DATABASE shield OWNER shield;
CREATE DATABASE storefront OWNER storefront;
REVOKE CONNECT ON DATABASE shield FROM PUBLIC;
REVOKE CONNECT ON DATABASE storefront FROM PUBLIC;
SQL
