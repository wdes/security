#!/bin/sh

PROJECT_ROOT="$(realpath "$(dirname "$0")/../")"

# Last checked: 07/12/2026
echo "Running in: $PROJECT_ROOT"

set -eu

OUT="$PROJECT_ROOT/data/collections/microsoft/email-servers.txt"

# Two sources, because neither one alone is the whole set:
#
# 1. Microsoft's endpoint feed, endpoint id 10: the SMTP-inbound (tcp 25) set
#    they publish. data/collections/microsoft/email-servers.txt has been this
#    list since it was created.
# 2. DNS. The feed leaves out the fleet that actually answers their MX
#    (*.olc.protection.outlook.com), and that is where the mail we send is
#    refused. Resolving the MX of the consumer domains is what surfaces it.
#
# The feed also lists 2a01:111:f400::/48 and 2a01:111:f403::/48 as SMTP-inbound,
# but no Microsoft MX publishes AAAA, so mail never routes over them. They stay
# in the file: they are what Microsoft says, and the point of the list is to
# know Microsoft's, not to model what today's resolvers return.
#
# The observed fleet is collapsed to /16, the shortest prefix that survives a
# re-resolve, and a /16 already covered by a published range is dropped rather
# than written twice. Every address it was built from is then checked against
# the ranges actually emitted, so the collapse cannot quietly lose one.
#
# AAAA on an MX is a tripwire, not a case to handle: Microsoft publishes none
# today, so one appearing means the routing assumptions elsewhere are stale.
# The script says so and stops instead of dropping the address.

CLIENT_REQUEST_ID='b10c5ed1-bad1-445f-b386-b919946339a7'
FEED="https://endpoints.office.com/endpoints/worldwide?clientrequestid=$CLIENT_REQUEST_ID&ServiceAreas=Exchange"

DOMAINS='hotmail.com outlook.com live.com msn.com'

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

# Addresses in a CIDR list: reads ranges, then addresses, and prints the
# addresses that no range contains. IPv4 only; callers handle IPv6 separately.
not_covered() {
    awk -F. '
        FNR == NR {
            if (index($0, ":")) next
            split($0, p, "/")
            split(p[1], o, ".")
            base = o[1] * 16777216 + o[2] * 65536 + o[3] * 256 + o[4]
            n++
            lo[n] = base
            hi[n] = base + 2 ^ (32 - p[2]) - 1
            next
        }
        {
            ip = $1 * 16777216 + $2 * 65536 + $3 * 256 + $4
            for (i = 1; i <= n; i++) if (ip >= lo[i] && ip <= hi[i]) next
            print $0
        }
    ' "$1" "$2"
}

# 1. Published SMTP-inbound ranges
curl -f -s -# "$FEED" | jq -r '.[] | select(.id == 10) | .ips[]' | sort -u -V > "$TMP/published"

if [ ! -s "$TMP/published" ]; then
    echo 'The endpoint feed returned no SMTP-inbound ranges: id 10 moved or the API changed' >&2
    exit 1
fi

# 2. The receiving fleet, from the MX of the consumer domains
: > "$TMP/mx"
for domain in $DOMAINS; do
    for host in $(dig +short MX "$domain" | awk '{print $2}' | sed 's/\.$//'); do
        dig +short A "$host"
        dig +short AAAA "$host"
    done >> "$TMP/mx"
done

if [ ! -s "$TMP/mx" ]; then
    echo 'No MX address resolved: dig, or the resolver, or the domains changed' >&2
    exit 1
fi

if grep -q ':' "$TMP/mx"; then
    echo 'An MX now publishes AAAA, which none did: revisit the IPv6 routing notes' >&2
    grep ':' "$TMP/mx" | sort -u | sed 's/^/    /' >&2
    exit 1
fi

awk -F. 'NF == 4 && $1 ~ /^[0-9]+$/ { print $1 "." $2 ".0.0/16" }' "$TMP/mx" | sort -u -V > "$TMP/collapsed"

# A /16 the published ranges already cover would be written twice
grep -v ':' "$TMP/published" > "$TMP/published-v4"
awk -F. 'FNR == NR {
            split($0, p, "/"); split(p[1], o, ".")
            base = o[1] * 16777216 + o[2] * 65536 + o[3] * 256 + o[4]
            n++; lo[n] = base; hi[n] = base + 2 ^ (32 - p[2]) - 1; next
        }
        {
            split($0, p, "/"); split(p[1], o, ".")
            base = o[1] * 16777216 + o[2] * 65536 + o[3] * 256 + o[4]
            for (i = 1; i <= n; i++) if (base >= lo[i] && base <= hi[i]) next
            print $0
        }' "$TMP/published-v4" "$TMP/collapsed" > "$TMP/observed"

# Same layout as before: IPv4 block first, IPv6 after
{ cat "$TMP/published-v4"; cat "$TMP/observed"; } | sort -u -V > "$TMP/v4"
grep ':' "$TMP/published" | sort -u -V > "$TMP/v6" || true

cat "$TMP/v4" "$TMP/v6" > "$TMP/new"

# Every resolved address has to be inside a range being written
if missing="$(not_covered "$TMP/v4" "$TMP/mx")" && [ -n "$missing" ]; then
    echo 'These MX addresses fall outside every range being written:' >&2
    echo "$missing" | sed 's/^/    /' >&2
    exit 1
fi

echo "Published SMTP-inbound ranges: $(wc -l < "$TMP/published")"
echo "MX addresses resolved:         $(wc -l < "$TMP/mx")"
echo "Receiving ranges added:        $(wc -l < "$TMP/observed")"

if diff -u "$OUT" "$TMP/new"; then
    echo 'Unchanged'
else
    cp "$TMP/new" "$OUT"
    echo "Written: $OUT"
fi
