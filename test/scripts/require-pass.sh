#!/usr/bin/env bash
# Use with pipefail. Go also exits successfully on a missing or skipped -run.
set -eu
(( $# > 0 )) || exit 2
awk -v names="$*" '
BEGIN {
    count = split(names, required, " ")
}
{ print }
$1 == "---" && $2 == "PASS:" { passed[$3] = 1 }
END {
    for (i = 1; i <= count; i++) {
        if (!passed[required[i]]) {
            print "Missing or skipped required test: " required[i] > "/dev/stderr"
            failed = 1
        }
    }
    exit failed
}'
