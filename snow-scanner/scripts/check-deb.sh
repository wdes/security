#!/bin/sh
#
# Integration test for the built .deb: install it and use it.
#
# Run inside a Debian trixie container, as root, from a checkout — the data
# check compares the installed files against what git tracks, so it needs the
# repository.
#
#   scripts/check-deb.sh /path/to/snow-scanner_1.1.0-1_amd64.deb
#
# What it is guarding against, in order of how likely it was to break:
#
#   1. A package that installs a service that cannot start, because the
#      EnvironmentFile its unit names was not shipped.
#   2. A package whose data files do not match the checkout, because the asset
#      list was a wildcard and picked up whatever was on the build machine.
#   3. A server that starts but answers 404 for /collections and /scanners,
#      because STATIC_DATA_DIR is not what the unit points at.

set -eu

# Re-run under `timeout`, once. A step that hangs produces no log at all — the
# runner only releases them when the step ends — so a bounded run that fails
# beats an unbounded one that says nothing. Exit 124 means it was cut short, and
# the phase lines say where it had got to.
if [ "${CHECK_DEB_WRAPPED:-}" != "1" ]; then
	CHECK_DEB_WRAPPED=1 exec timeout "${CHECK_DEB_TIMEOUT:-600}" "$0" "$@"
fi

DEB="${1:?usage: check-deb.sh <path to .deb>}"
REPO="$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null)" || REPO=""
if [ -z "$REPO" ]; then
	REPO="$(cd "$(dirname "$0")/.." && pwd)"
fi

PASS=0
FAIL=0
SECTION="startup"

# Retries and curls all have timeouts, but one stuck command (a client waiting on
# a socket, a unit verifier waiting on a bus) would otherwise hold the job until
# its own timeout and take the log with it. This turns that into a failure that
# names the section it died in.
WATCHDOG_SECONDS="${WATCHDOG_SECONDS:-900}"
SECTION_FILE="$(mktemp)"
DONE_FILE="$(mktemp)"
rm -f "$DONE_FILE"
printf 'startup' > "$SECTION_FILE"

# A finished run must not be killed by its own watchdog, which is what happened
# the first time this ran: 28 of 28 checks passed and the step still exited 143
# because the timer fired as the script was leaving.
(
	waited=0
	while [ "$waited" -lt "$WATCHDOG_SECONDS" ]; do
		[ -f "$DONE_FILE" ] && exit 0
		sleep 5
		waited=$((waited + 5))
	done
	[ -f "$DONE_FILE" ] && exit 0
	printf '\nwatchdog: still running after %ss, stuck in: %s\n' \
		"$WATCHDOG_SECONDS" "$(cat "$SECTION_FILE")" >&2
	# `$$` is the script's pid, not the process group: the group here includes
	# the shell the CI runner is waiting on, and killing it reports 143 instead
	# of whatever the checks concluded.
	kill -TERM "$$"
) &
WATCHDOG=$!

ok() {
	PASS=$((PASS + 1))
	printf '  ok    %s\n' "$1"
}

bad() {
	FAIL=$((FAIL + 1))
	printf '  FAIL  %s\n' "$1" >&2
}

check() {
	# check <description> <command...>
	description="$1"
	shift
	if "$@" >/dev/null 2>&1; then ok "$description"; else bad "$description"; fi
}

section() {
	SECTION="$1"
	printf '%s' "$1" > "$SECTION_FILE"
	printf '\n== %s  (%s)\n' "$1" "$(date -u +%H:%M:%S)"
}

cleanup() {
	touch "$DONE_FILE" 2>/dev/null || true
	kill "$WATCHDOG" 2>/dev/null || true

	if [ -n "${SERVER_PID:-}" ]; then
		# Bounded, because the server handles SIGTERM for a graceful shutdown
		# and a bare `wait` then blocks on it forever. A server still alive
		# when the script returns keeps the step's process tree open and the
		# step never finishes, which is what four runs did in a row.
		kill -TERM "$SERVER_PID" 2>/dev/null || true

		tries=0
		while kill -0 "$SERVER_PID" 2>/dev/null && [ "$tries" -lt 20 ]; do
			sleep 0.5
			tries=$((tries + 1))
		done

		if kill -0 "$SERVER_PID" 2>/dev/null; then
			echo "server ignored SIGTERM for 10s, sending SIGKILL" >&2
			kill -KILL "$SERVER_PID" 2>/dev/null || true
		fi

		wait "$SERVER_PID" 2>/dev/null || true
	fi
}
trap cleanup EXIT INT TERM

section "Install"
timeout 300 dpkg -i "$DEB" >/dev/null 2>&1 || timeout 300 dpkg -i "$DEB" || {
	bad "dpkg -i failed"
	exit 1
}
ok "dpkg -i $DEB"

check "package is registered" dpkg-query -W -f='${Package}' snow-scanner

section "Files and modes"
# Deliberately not `--help`: the Rocket binary has no such flag, so it treats
# the argument as configuration and starts serving, which is what hung six runs
# here for ten minutes each. The server is exercised for real further down; this
# only asserts the file is what the package claims it is.
for binary in /usr/bin/snow-scanner /usr/bin/snow-scanner-worker; do
	check "$binary is 755" test "$(stat -c %a "$binary")" = 755
	check "$binary is executable and non-empty" test -x "$binary" -a -s "$binary"
done

for unit in /lib/systemd/system/snow-scanner.service /lib/systemd/system/snow-scanner-worker.service; do
	check "$unit is installed" test -f "$unit"
done

# The units have a non-optional `EnvironmentFile=`, so a package missing these
# installs services that fail immediately. This is the regression that shipped.
for conf in /etc/snow-scanner/.env /etc/snow-scanner/worker.env; do
	check "$conf exists" test -f "$conf"
	check "$conf is a dpkg conffile" sh -c "dpkg-query -W -f='\${Conffiles}' snow-scanner | grep -q ' $conf '"
done

check "both units verify" timeout 60 systemd-analyze verify \
	/lib/systemd/system/snow-scanner.service \
	/lib/systemd/system/snow-scanner-worker.service

section "Data files match the checkout"
# Every data file git tracks has to be in the package. A wildcard asset list
# used to pull in a gitignored 44 MB file locally, so a CI build produced a
# different package from a developer's.
tracked_count="$(cd "$REPO" && git ls-files data | wc -l)"
if [ "$tracked_count" -eq 0 ]; then
	bad "git ls-files data found nothing — the check is looking in the wrong place"
fi

missing=0
for tracked in $(cd "$REPO" && git ls-files data); do
	installed="/usr/share/snow-scanner/${tracked}"
	if [ ! -f "$installed" ]; then
		bad "missing from the package: $tracked"
		missing=$((missing + 1))
	fi
done
[ "$missing" -eq 0 ] && [ "$tracked_count" -gt 0 ] &&
	ok "all $tracked_count tracked data files are installed"

section "Start the server"
# Read the values the *package* ships, so this tests the shipped defaults
# rather than whatever this script would have chosen.
shipped() {
	sed -n "s/^$1=//p" /etc/snow-scanner/.env | tail -1
}

SERVER_ADDRESS="$(shipped SERVER_ADDRESS)"
STATIC_DATA_DIR="$(shipped STATIC_DATA_DIR)"
export SERVER_ADDRESS STATIC_DATA_DIR
export DB_URL="${DB_URL:?set DB_URL to a throwaway database}"

[ -n "$STATIC_DATA_DIR" ] || {
	bad "/etc/snow-scanner/.env does not set STATIC_DATA_DIR"
	exit 1
}

# The package ships the schema but nothing applies it automatically: the Rocket
# binary has no migrate subcommand. Parse the DSN once and feed each file to the
# client, which is also what an operator following the documentation does.
DB_URL_PARSED="$(printf '%s' "$DB_URL" | sed -e 's|^[a-z+]*://||')"
db_credentials="${DB_URL_PARSED%%@*}"
db_hostport="${DB_URL_PARSED#*@}"
db_user="${db_credentials%%:*}"
db_password="${db_credentials#*:}"
db_hostport="${db_hostport%%/*}"
db_host="${db_hostport%%:*}"
db_port="${db_hostport#*:}"
[ "$db_port" = "$db_hostport" ] && db_port=3306

for migration in /usr/share/snow-scanner/migrations/*.sql; do
	if ! mariadb 		--host="$db_host" --port="$db_port" --user="$db_user" 		--password="$db_password" --database="${DB_URL_PARSED##*/}" 		<"$migration" >/tmp/migrate.log 2>&1; then
		bad "applying $migration failed"
		cat /tmp/migrate.log
		exit 1
	fi
done
ok "the shipped migrations created the schema"

# A direct child on purpose: `setsid` re-parents the server, so `$!` would be
# the pid of a process that exits immediately and the kill below would miss the
# real one. Descriptors are redirected, which is all the isolation needed.
snow-scanner >/tmp/server.log 2>&1 </dev/null &
SERVER_PID=$!

port="${SERVER_ADDRESS##*:}"
for _ in $(seq 1 40); do
	curl -fsS --max-time 5 "http://127.0.0.1:$port/ping" >/dev/null 2>&1 && break
	sleep 0.5
done

if ! curl -fsS --max-time 5 "http://127.0.0.1:$port/ping" >/dev/null 2>&1; then
	bad "the server never answered on 127.0.0.1:$port"
	cat /tmp/server.log
	exit 1
fi

status() {
	curl -s --max-time 10 -o /dev/null -w '%{http_code}' "$@"
}

check "GET /ping answers 200" test "$(status "http://127.0.0.1:$port/ping")" = 200
check "GET / answers 200" test "$(status "http://127.0.0.1:$port/")" = 200

section "Serving the packaged data"
# The reason STATIC_DATA_DIR exists: these two read files off disk, and a server
# whose data path is wrong answers 404 for both while looking perfectly healthy.
collection_body="$(curl -fsS --max-time 10 "http://127.0.0.1:$port/collections/wdes/bad-networks.txt" || true)"
if [ -n "$collection_body" ]; then
	ok "GET /collections/wdes/bad-networks.txt serves content"
else
	bad "GET /collections/wdes/bad-networks.txt returned nothing"
fi

check "the served collection matches the packaged file" sh -c \
	"curl -fsS --max-time 10 'http://127.0.0.1:$port/collections/wdes/bad-networks.txt' | cmp -s - /usr/share/snow-scanner/data/collections/wdes/bad-networks.txt"

check "GET /scanners/censys serves the packaged file" sh -c \
	"curl -fsS --max-time 10 'http://127.0.0.1:$port/scanners/censys' | cmp -s - /usr/share/snow-scanner/data/scanners/censys.txt"

# 422, not 404: the scanner name is a path parameter with its own parser, and
# Rocket answers a parse failure with 422 before the handler runs.
check "GET /scanners/unknown is refused" test "$(status "http://127.0.0.1:$port/scanners/unknown")" = 422

section "Traversal"
# The status varies with how Rocket matches the manipulated path (422 today),
# so the assertion is that it is not served, not that it is any one code.
traversal_status="$(status --path-as-is "http://127.0.0.1:$port/collections/../../etc/passwd")"
check "a traversal attempt is not served" test "$traversal_status" != 200
check "a traversal attempt leaks nothing" sh -c \
	"! curl -s --max-time 10 --path-as-is 'http://127.0.0.1:$port/collections/../../etc/passwd' | grep -q '^root:'"

section "Report and scan"
check "POST /report with a non-address answers 422" test \
	"$(status -X POST -d 'ip=nope' "http://127.0.0.1:$port/report")" = 422

check "POST /scan with a short username answers 422" test \
	"$(status -X POST -d 'username=bob&ips=203.0.113.0/24' "http://127.0.0.1:$port/scan")" = 422

check "POST /scan with a bad range answers 422" test \
	"$(status -X POST -d 'username=william&ips=nope' "http://127.0.0.1:$port/scan")" = 422

check "POST /scan accepts a range" sh -c \
	"curl -fsS --max-time 10 -X POST -d 'username=william&ips=203.0.113.0/24' 'http://127.0.0.1:$port/scan' | grep -q 'New task added'"

check "GET /scan/tasks lists it" sh -c \
	"curl -fsS --max-time 10 'http://127.0.0.1:$port/scan/tasks' | grep -q '203.0.113.0/24'"

touch "$DONE_FILE"
printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"

if [ "$FAIL" -ne 0 ]; then
	exit 1
fi

# Explicit, because falling off the end of a script whose trap kills a
# background process is how the previous runs ended up reporting 143.
exit 0
