#!/bin/sh
# For disposable test VMs only. The distro can leave PID files and VTY
# sockets behind after frr.service stops. Never remove them on the host.
set -eu
test "$#" -eq 1
timeout=240s
if [ "${FIREWALL404_FRR_TIMEOUT:-}" = yes ]; then
    timeout=340s
fi

exec unshare --net --mount --propagation private sh -ec '
    if [ -d /run/frr ]; then
        mount -t tmpfs -o mode=0755,nodev,nosuid,noexec tmpfs /run/frr
    fi
    exec env FIREWALL404_FRR_NS=yes "$@"
' sh "$1" -test.run '^TestFRRTraffic$' -test.v -test.timeout "$timeout"
