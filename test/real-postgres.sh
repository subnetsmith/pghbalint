#!/bin/bash
# Compare pghbalint with a real PostgreSQL 16 or newer on a throwaway machine (used in CI).
# It REPLACES the server's pg_hba.conf, so never run it on a server you care about.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for CI: this overwrites pg_hba.conf"; exit 1; }
cd "$(dirname "$0")/.."

sql() { sudo -u postgres psql -XAtq -c "$1"; }
HBA=$(sql 'show hba_file')
sql 'select version()'
install_hba() { sudo cp "$1" "$HBA"; sudo chown postgres: "$HBA"; }
same() { [ "$2" = "$3" ] || { printf '%s differs\npostgres:\n%s\npghbalint:\n%s\n' "$1" "$2" "$3"; exit 1; }; echo "ok: $1"; }

# 1. Both must refuse exactly the same lines. This view reads the file without loading it.
install_hba sample/bad.conf
sql 'select line_number, error from pg_hba_file_rules where error is not null order by 1'
same "refused lines" \
  "$(sql 'select line_number from pg_hba_file_rules where error is not null order by 1')" \
  "$(java -jar pghbalint.jar sample/bad.conf | awk '/\[bad-line\]$/ {print $1}')"
same "short address 192.168.1/24" "$(sql "select address from pg_hba_file_rules where line_number = 3")" 192.168.0.1
same "quoted and split users" "$(sql "select user_name from pg_hba_file_rules where line_number = 3")" '{"b,c",d}'

# 2. The good samples load, and the rule under the "\" comment is really missing.
install_hba sample/good.conf
same "good.conf loads" "$(sql 'select count(*) from pg_hba_file_rules where error is not null')" 0
install_hba sample/pg_hba.conf
same "pg_hba.conf loads" "$(sql 'select count(*) from pg_hba_file_rules where error is not null')" 0
same "swallowed line" "$(sql 'select count(*) from pg_hba_file_rules where line_number in (8, 9)')" 0

# 3. A reject under a wider allow blocks nobody; on top it does.
login() { psql -XAtq -h 127.0.0.1 -U postgres -c 'select 1' 2>&1 || true; }
try() { printf 'local all all peer\n%s\n%s\n' "$1" "$2" > hba.tmp; install_hba hba.tmp; sql 'select pg_reload_conf()' > /dev/null; sleep 1; }
allow='host all all 127.0.0.0/8 trust' reject='host all postgres 127.0.0.1/32 reject'
try "$allow" "$reject"; same "late reject does nothing" "$(login)" 1
try "$reject" "$allow"; login | grep -q 'rejects connection'; echo "ok: early reject blocks"

# Plain connections turned away first: "host" then only lets TLS in.
try 'hostnossl all all 0.0.0.0/0 reject' 'host all all 127.0.0.1/32 trust'
PGSSLMODE=disable login | grep -q 'rejects connection'; same "hostnossl reject keeps plain out" "$(PGSSLMODE=require login)" 1

# These look like "everything" or a range and match nobody.
for words in '* all 127.0.0.1/32' 'all % 127.0.0.1/32' 'all * 127.0.0.1/32' 'all all *' 'all all 127.0.0.*' 'all all 127.0.0.256' 'all all "all"'; do
  try "host $words trust" ''; login | grep -q 'no pg_hba.conf entry'; echo "ok: [$words] matches nobody"
done
# The mask is upside down, so any address ending in .1 matches 10.0.0.1.
try 'host all all 10.0.0.1 0.0.0.255 trust' ''; same "upside-down mask" "$(login)" 1

# 4. After a bad line a reload keeps the old rules (the reject above), and a restart fails.
try "$reject" "$allow"
for bad in 'local all all MD5' 'hostssl all all 10.1.1.1/32 md5 clientcert=1' $'\ufeff# saved with a BOM'; do
  try "$allow" "$bad"; login | grep -q 'rejects connection'; echo "ok: reload keeps old rules after [$bad]"
done
if sudo systemctl restart "$(systemctl list-units --plain --no-legend 'postgresql@*' | awk '{print $1; exit}')"; then
  echo "restart worked with a bad line"; exit 1
fi
echo "ok: restart refuses the bad file"
