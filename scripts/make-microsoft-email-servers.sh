#!/bin/sh

PROJECT_ROOT="$(realpath "$(dirname "$0")/../")"

# Last checked: 06/12/2026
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
# re-resolve. Every address it was built from is checked to be inside a range
# the script emits, so the collapse can never quietly widen past what was seen.
# If Microsoft ever spreads the MX outside one /16, more lines appear here
# instead of the script inventing a bigger block.

CLIENT_REQUEST_ID='b10c5ed1-bad1-445f-b386-b919946339a7'
FEED="https://endpoints.office.com/endpoints/worldwide?clientrequestid=$CLIENT_REQUEST_ID&ServiceArea=Exchange"

DOMAINS='hotmail.com outlook.com live.com msn.com'

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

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
    done >> "$TMP/mx"
done

if [ ! -s "$TMP/mx" ]; then
    echo 'No MX address resolved: dig, or the resolver, or the domains changed' >&2
    exit 1
fi

awk -F. 'NF == 4 && $1 ~ /^[0-9]+$/ { print $1 "." $2 ".0.0/16" }' "$TMP/mx" | sort -u -V > "$TMP/observed"

# Every MX address has to fall inside a range being written, or the /16 collapse lost something
while read -r address; do
    net="$(echo "$address" | awk -F. '{ print $1 "." $2 ".0.0/16" }')"
    grep -qx "$net" "$TMP/observed" || {
        echo "MX address $address is outside the ranges this script emits" >&2
        exit 1
    }
done < "$TMP/mx"

# Same layout as before: IPv4 block first, IPv6 after
{ grep -v ':' "$TMP/published"; cat "$TMP/observed"; } | sort -u -V > "$TMP/v4"
grep ':' "$TMP/published" | sort -u -V > "$TMP/v6"

cat "$TMP/v4" "$TMP/v6" > "$TMP/new"

echo "Published SMTP-inbound ranges: $(wc -l < "$TMP/published")"
echo "MX addresses resolved:         $(wc -l < "$TMP/mx")"
echo "Receiving ranges observed:     $(wc -l < "$TMP/observed")"

if diff -u "$OUT" "$TMP/new"; then
    echo 'Unchanged'
else
    cp "$TMP/new" "$OUT"
    echo "Written: $OUT"
fi
