#!/bin/sh
if [ "${0##*/}" = zzzz-openmptcprouterkeen.sh ]; then
    test -f /opt/etc/omrkeen/policy.owner || exit 0
    exec /opt/lib/omrkeen/current/omrkeen-policy wake
fi
exec /opt/lib/omrkeen/current/omrkeen-policy "$@"
