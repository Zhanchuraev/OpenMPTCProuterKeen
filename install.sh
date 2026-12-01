#!/bin/sh
# Run with Entware sh on a 64-bit ARM Keenetic.
set -eu
PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077
version=v0.2.0
repo=https://github.com/Zhanchuraev/OpenMPTCProuterKeen
asset=OpenMPTCProuterKeen-linux-arm64.tar.gz
base=/opt/lib/omrkeen
state=/opt/etc/omrkeen
run=/opt/var/run/omrkeen
init=/opt/etc/init.d/S96omrkeen
listen=
case "$#" in 0) :;; 2) test "$1" = --listen || exit 2; listen=$2;; *) echo 'Usage: install.sh [--listen PRIVATE_IPV4:PORT]' >&2; exit 2;; esac
test "$(id -u)" = 0 || { echo 'Run as root.' >&2; exit 1; }
test "$(uname -m)" = aarch64 && test -x /opt/bin/opkg && test -c /dev/net/tun || { echo 'Requires Entware, Linux ARM64 and /dev/net/tun.' >&2; exit 1; }
for cmd in curl tar sha256sum mktemp; do command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }; done
tmp=$(mktemp -d)
lock=/opt/var/run/.omrkeen-install-lock
mkdir -p /opt/var/run
if ! mkdir "$lock"; then rmdir "$tmp"; echo 'Another maintenance operation holds the lock.' >&2; exit 1; fi
trap 'rm -rf "$tmp"; rmdir "$lock"' EXIT
curl -qfSL --retry 3 "$repo/releases/download/$version/$asset" -o "$tmp/$asset"
curl -qfSL --retry 3 "$repo/releases/download/$version/SHA256SUMS" -o "$tmp/sums"
(cd "$tmp"; awk -v file="$asset" '$2 == file {print}' sums > check; test "$(wc -l < check)" -eq 1; sha256sum -c check)
mkdir "$tmp/pkg"
tar -xzf "$tmp/$asset" -C "$tmp/pkg"
for f in mqvpn omrkeen omrkeen-socks omrkeen-policy uninstall.sh service.sh policy.sh; do test -f "$tmp/pkg/$f" && test ! -L "$tmp/pkg/$f" || exit 1; chmod 755 "$tmp/pkg/$f"; done
"$tmp/pkg/omrkeen" version
"$tmp/pkg/mqvpn" --version
if test -n "$listen"; then "$tmp/pkg/omrkeen" validate-listen -listen "$listen"; fi
for d in "$base" "$state"; do
 test ! -L "$d" || exit 1
 if test -e "$d" && ! test -f "$d/.omrkeen-managed"; then echo "Unmanaged directory $d" >&2; exit 1; fi
done
checklink() {
 if test -e "$1" || test -L "$1"; then test "$(readlink "$1" || :)" = "$2" || { echo "Path occupied: $1" >&2; exit 1; }; fi
}
checklink "$init" "$base/current/service.sh"
checklink /opt/sbin/omrkeen "$base/current/omrkeen"
checklink /opt/sbin/omrkeen-socks "$base/current/omrkeen-socks"
checklink /opt/sbin/omrkeen-uninstall "$base/current/uninstall.sh"
old=
if test -L "$base/current"; then old=$(readlink "$base/current"); fi
if test -z "$old" && { test -e "$run" || test -L "$run"; }; then echo "Runtime path occupied: $run" >&2; exit 1; fi
mkdir -p "$base/releases" "$state" /opt/etc/init.d /opt/sbin
touch "$base/.omrkeen-managed" "$state/.omrkeen-managed"
release="$base/releases/$version"
if test "$old" = "$release" && { test -z "$listen" || test "$(cat "$state/listen")" = "$listen"; } && "$init" status >/dev/null; then
 if test -f "$state/policy.owner"; then sh "$base/current/policy.sh" start; fi
 echo "Already installed / Уже установлено: $version"
 exit 0
fi
if ! test -d "$release"; then
 stage=$(mktemp -d "$base/releases/.stage.XXXXXX")
 if ! cp -R "$tmp/pkg/." "$stage/"; then rm -rf "$stage"; exit 1; fi
 mv "$stage" "$release"
fi
if test -f "$state/listen"; then cp "$state/listen" "$tmp/old-listen"; fi
was_running=0
action=start
if test -n "$old" && "$base/current/service.sh" status >/dev/null; then
 was_running=1
 for link in /proc/[0-9]*/exe; do
  if test "$(readlink "$link" 2>/dev/null || :)" = "$old/mqvpn"; then action=resume; break; fi
 done
fi
if test -n "$old"; then "$base/current/service.sh" stop; fi
if test -n "$listen"; then printf '%s\n' "$listen" >"$state/listen"; elif ! test -f "$state/listen"; then printf '%s\n' 127.0.0.1:8098 >"$state/listen"; fi
# Use direct symlinks with one level of indirection through current.
rm -f "$base/current"
ln -s "$release" "$base/current"
for pair in "$init:service.sh" "/opt/sbin/omrkeen:omrkeen" "/opt/sbin/omrkeen-socks:omrkeen-socks" "/opt/sbin/omrkeen-uninstall:uninstall.sh"; do
 link=${pair%:*}; target=${pair##*:}
 test -L "$link" || ln -s "$base/current/$target" "$link"
done
if ! "$init" "$action"; then
 "$init" stop || exit 1
 if test -n "$old"; then
  rm -f "$base/current"; ln -s "$old" "$base/current"
  if test -f "$tmp/old-listen"; then cp "$tmp/old-listen" "$state/listen"; fi
  if test "$was_running" = 1; then "$init" "$action"; fi
 else
  echo 'Panel failed to start. Inspect the error above. To remove: /opt/sbin/omrkeen-uninstall' >&2
 fi
 exit 1
fi
echo "Panel / Панель: http://$(cat "$state/listen")/"
if test ! -f "$state/account.json"; then
 echo 'Open the panel, choose a username and enter your password twice (10–128 characters).'
 echo 'Откройте панель, выберите имя пользователя и дважды введите пароль (10–128 символов).'
fi
