#!/usr/bin/env bash
# The CI runner and its database have a private CA and a fresh password.
set -euo pipefail
umask 077
dir=$(mktemp -d "${RUNNER_TEMP:?}/pg.XXXXXXXX")
cd "$dir"
openssl rand -hex 32 > password
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=rsim-test-root \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout server.key -out request 2>/dev/null
echo 'subjectAltName=DNS:localhost,IP:127.0.0.1' > extensions
openssl x509 -req -in request -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 1 -extfile extensions -out server.pem
initdb --no-locale -D db -U rsim --auth-host=scram-sha-256 --auth-local=trust --pwfile=password
printf '%s\n' 'local all all trust' 'hostssl all all 127.0.0.1/32 scram-sha-256' > db/pg_hba.conf
pg_ctl -D "$dir/db" -l pg.log -o "-c listen_addresses=127.0.0.1 -p 55432 -k $dir -c ssl=on -c ssl_cert_file=$dir/server.pem -c ssl_key_file=$dir/server.key" start
{
  echo "RSIM_TEST_PGDATA=$dir/db"
  echo "RSIM_INVENTORY_PASSWORD_FILE=$dir/password"
  echo "RSIM_INVENTORY_CA_FILE=$dir/ca.pem"
} >> "${GITHUB_ENV:?}"
createdb -h "$dir" -p 55432 -U rsim rsim_test
