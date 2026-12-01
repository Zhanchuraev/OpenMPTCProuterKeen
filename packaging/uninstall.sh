#!/bin/sh
set -eu
PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin
test "$(id -u)" = 0
base=/opt/lib/omrkeen
state=/opt/etc/omrkeen
run=/opt/var/run/omrkeen
init=/opt/etc/init.d/S96omrkeen
test -f "$base/.omrkeen-managed" && test -f "$state/.omrkeen-managed" || { echo 'Ownership markers missing.' >&2; exit 1; }
for dir in "$base" "$state" "$run"; do test ! -L "$dir" || exit 1; done
lock=/opt/var/run/.omrkeen-install-lock
mkdir "$lock" || { echo 'Another maintenance operation holds the lock.' >&2; exit 1; }
trap 'rmdir "$lock"' EXIT
if test -f "$state/policy.owner"; then
 sh "$base/current/policy.sh" disable
fi
"$base/current/service.sh" stop
# Refuse to remove binaries still running outside this service.
for link in /proc/[0-9]*/exe; do
 exe=$(readlink "$link" 2>/dev/null) || continue
 case "$exe" in "$base"/releases/*/omrkeen|"$base"/releases/*/mqvpn|"$base"/releases/*/omrkeen-socks|"$base"/releases/*/omrkeen-policy)
  echo "Stop manually started process ${link%/exe} before removal." >&2; exit 1;;
 esac
done
remove_link() { if test "$(readlink "$1" 2>/dev/null || :)" = "$2"; then rm -f "$1"; fi; }
remove_link "$init" "$base/current/service.sh"
remove_link /opt/sbin/omrkeen "$base/current/omrkeen"
remove_link /opt/sbin/omrkeen-socks "$base/current/omrkeen-socks"
remove_link /opt/sbin/omrkeen-uninstall "$base/current/uninstall.sh"
rm -rf "$run" "$state" "$base"
echo 'OpenMPTCProuterKeen removed / OpenMPTCProuterKeen удалён.'
