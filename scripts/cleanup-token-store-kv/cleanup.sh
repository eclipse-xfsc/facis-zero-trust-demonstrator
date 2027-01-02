#!/usr/bin/env bash
# One-off cleanup of upstream token values the token store left in OpenBao KV before its sweep took
# retired rows' values. Dry run by default: prints counts only, never a value or an id (it never
# reads a data/ path). With --apply it applies the store's own sweep rule: a value goes only if two
# looks, --wait apart by this script's own timer, both found it unused in the same way (both
# without a row, or both with its row retired or failed), and a final check under the token's
# advisory lock (the one activation holds) still finds it so; the deletion is of all versions and
# the metadata, made while that lock is held. OpenBao's DELETE is not tied to the lock, so the run
# needs the store's acquisitions and renewals stopped. No timestamp from the database,
# OpenBao or this machine is compared with another. See README.md.
set -euo pipefail
export LC_ALL=C

usage() {
  cat <<'EOF'
usage: cleanup.sh --openbao-url URL --token-file FILE --kv-prefix PREFIX --psql "COMMAND" [--mount secret] [--wait 600] [--apply]

  --openbao-url URL   OpenBao address (for zone B: a kubectl port-forward to ztd-openbao)
  --token-file FILE   a file holding an OpenBao token with list, read and delete on
                      <mount>/metadata/<prefix>/*; read per request, never printed
  --kv-prefix PREFIX  the store's kv_prefix (acquisition.json), e.g. ztd/m3/zone-b/upstream
  --psql "COMMAND"    a psql command line reading SQL on stdin, connected to the store's database;
                      the script adds -X, so no psqlrc is read
  --mount NAME        the KV v2 mount (default secret)
  --wait SECONDS      with --apply, the time between the two looks (default 600, the store's
                      orphan age; less is refused)
  --apply             delete; without it nothing is changed
EOF
}

mount=secret apply=false wait=600 bao='' token_file='' prefix='' psql_cmd=''
while [ $# -gt 0 ]; do
  case "$1" in
    --openbao-url) bao=${2%/}; shift 2 ;;
    --token-file) token_file=$2; shift 2 ;;
    --kv-prefix) prefix=${2%/}; shift 2 ;;
    --psql) psql_cmd=$2; shift 2 ;;
    --mount) mount=$2; shift 2 ;;
    --wait) wait=$2; shift 2 ;;
    --apply) apply=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[ -n "$bao" ] && [ -n "$token_file" ] && [ -n "$prefix" ] && [ -n "$psql_cmd" ] || { usage >&2; exit 2; }
[ -r "$token_file" ] || { echo "token file not readable" >&2; exit 2; }
[[ "$prefix" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ ]] || { echo "kv prefix must be plain path segments" >&2; exit 2; }
[[ "$mount" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "mount must be one plain path segment" >&2; exit 2; }
# The floor is the store's orphan age; CLEANUP_MIN_WAIT lowers it for the local test run only.
[[ "$wait" =~ ^[0-9]+$ ]] && [ "$wait" -ge "${CLEANUP_MIN_WAIT:-600}" ] || { echo "--wait must be at least 600" >&2; exit 2; }
for c in curl jq; do command -v "$c" >/dev/null || { echo "$c required" >&2; exit 2; }; done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
meta="$bao/v1/$mount/metadata/$prefix"
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

# call METHOD URL: the answer's body on stdout, its status in $work/status. The token goes to curl
# in a header file, never on a command line. A request is bounded to 30 s; one that times out has
# status 000, and a DELETE so ended counts as failed and is not repeated: whether the value went is
# not known, and a later run checks it again.
call() {
  printf 'X-Vault-Token: %s\n' "$(tr -d '\r\n' < "$token_file")" > "$work/hdr"
  rm -f "$work/body"
  curl -sS --max-time 30 -o "$work/body" -w '%{http_code}' -H @"$work/hdr" -X "$1" "$2" > "$work/status" 2>/dev/null || echo 000 > "$work/status"
  rm -f "$work/hdr"
  cat "$work/body" 2>/dev/null || true
}

# look FILE: "id dead|none" for each id under the prefix that has no live row, sorted; counts in
# $work/counts. Every key, page by page (OpenBao's paginated list); the rows read-only.
look() {
  : > "$work/keys"
  local after='' page s n next
  while :; do
    local q="list=true&limit=1000"; [ -n "$after" ] && q="$q&after=$after"
    page=$(call GET "$meta?$q")
    s=$(cat "$work/status")
    [ "$s" = 404 ] && break
    [ "$s" = 200 ] || { echo "list $prefix: status $s" >&2; exit 1; }
    n=$(jq -r '.data.keys | length' <<<"$page")
    jq -r '.data.keys[]' <<<"$page" >> "$work/keys"
    [ "$n" = 1000 ] || break
    next=$(jq -r '.data.keys[-1]' <<<"$page")
    [[ "$next" > "$after" ]] || break
    after=$next
  done
  grep -E "$uuid" "$work/keys" | sort -u > "$work/ids" || true
  $psql_cmd -X -qAtF ' ' -v ON_ERROR_STOP=1 > "$work/rows" <<SQL
BEGIN READ ONLY;
SELECT token_id, CASE WHEN state IN ('active', 'renewing') THEN 'live' ELSE 'dead' END
  FROM upstream_token WHERE token_ref LIKE '${prefix}/%';
COMMIT;
SQL
  grep -E '^[0-9a-f-]{36} (live|dead)$' "$work/rows" | sort > "$work/state" || true
  join -a1 -e none -o 0,2.2 "$work/ids" "$work/state" > "$work/class"
  awk '$2!="live"' "$work/class" > "$1"
  printf '"values":%s,"live":%s,"retired_or_failed":%s,"without_row":%s' "$(wc -l < "$work/ids" | tr -d ' ')" \
    "$(awk '$2=="live"' "$work/class" | wc -l | tr -d ' ')" "$(awk '$2=="dead"' "$work/class" | wc -l | tr -d ' ')" \
    "$(awk '$2=="none"' "$work/class" | wc -l | tr -d ' ')" > "$work/counts"
}

look "$work/first"
printf '{"prefix":"%s","apply":%s,"first_look":{%s}' "$prefix" "$apply" "$(cat "$work/counts")"
if [ "$apply" != true ]; then
  printf '}\n'
  exit 0
fi

sleep "$wait"
look "$work/second"
comm -12 "$work/first" "$work/second" > "$work/candidates"
printf ',"second_look":{%s},"unused_in_both":%s' "$(cat "$work/counts")" "$(wc -l < "$work/candidates" | tr -d ' ')"

# Each candidate: in one psql session, take the token's advisory lock in a read-only READ COMMITTED
# transaction (explicit: under REPEATABLE READ the snapshot would predate the wait), check in a
# later statement that the row is still as both looks found it, delete the value while the lock is
# held, then end the transaction. An activation of that token_id waits on the lock and cannot
# commit in between.
mkfifo "$work/to-psql" "$work/from-psql"
# -X: no psqlrc, whose ON_ERROR_ROLLBACK=on would let the check answer after a failed lock wait.
$psql_cmd -X -qAt < "$work/to-psql" > "$work/from-psql" 2>/dev/null &
exec 3> "$work/to-psql" 4< "$work/from-psql"
# A write to a session that has gone fails instead of killing the script, so the counts still print.
trap '' PIPE
# q SQL: the statement's last output line, and success only once psql echoed the end marker. A
# session that ends before it (psql gone, connection lost) fails q, so no answer is taken from a
# session that may no longer hold the lock. The write is in a subshell: bash 3.2 (macOS) keeps a
# failed write's buffer and would flush it to stdout later.
q() {
  (printf '%s\n\\echo __end\n' "$1" >&3) 2>/dev/null || return 1
  local l out=''
  while IFS= read -r l <&4; do
    [ "$l" = __end ] && { printf '%s' "$out"; return 0; }
    out=$l
  done
  return 1
}
lost() { failed=$((failed + 1)) lost=1; }
deleted=0 kept=0 failed=0 lost=0
while read -r id class; do
  [[ "$id" =~ $uuid ]] || continue
  now=$(q "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY; SET LOCAL lock_timeout = '30s'; SELECT pg_advisory_xact_lock(hashtextextended('$id'::text, 0)); SELECT coalesce((SELECT CASE WHEN state IN ('active', 'renewing') THEN 'live' ELSE 'dead' END FROM upstream_token WHERE token_id = '$id'), 'none');") || { lost; break; }
  if [ "$now" != "$class" ]; then
    q "ROLLBACK;" >/dev/null || { lost; break; }
    case "$now" in live|dead|none) kept=$((kept + 1)) ;; *) failed=$((failed + 1)) ;; esac
    continue
  fi
  call DELETE "$meta/$id" >/dev/null
  case "$(cat "$work/status")" in 204|200) deleted=$((deleted + 1)) ;; *) failed=$((failed + 1)) ;; esac
  q "COMMIT;" >/dev/null || { lost; break; }
done < "$work/candidates"
exec 3>&- 4<&-
wait
printf ',"deleted":%s,"kept_changed_at_recheck":%s,"failed":%s}\n' "$deleted" "$kept" "$failed"
[ "$lost" = 0 ] || echo "the database session ended before its answer: stopped, nothing more deleted" >&2
[ "$failed" = 0 ]
