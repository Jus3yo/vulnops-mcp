#!/bin/sh
# description: Report whether Linux is waiting for a reboot (read-only, changes nothing).
# reboot: no
# rollback: none needed (read-only)
if [ -f /var/run/reboot-required ]; then
    echo "RebootPending: True"
    cat /var/run/reboot-required.pkgs 2>/dev/null
elif command -v needs-restarting >/dev/null 2>&1; then
    if needs-restarting -r >/dev/null 2>&1; then
        echo "RebootPending: False"
    else
        echo "RebootPending: True"
    fi
else
    echo "RebootPending: False"
fi
