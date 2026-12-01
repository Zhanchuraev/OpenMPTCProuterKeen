#!/bin/sh
# Entware init entry (also invoked by the installer and uninstaller).
set -eu
PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin
BASE=/opt/lib/omrkeen
STATE=/opt/etc/omrkeen
RUN=/opt/var/run/omrkeen
umask 077
mkdir -p "$RUN"
read_pid() {
 component=${1:-panel}
 case "$component" in panel) binary=omrkeen;; socks) binary=omrkeen-socks;; *) return 1;; esac
 test -f "$RUN/$component.pid" && read -r pid < "$RUN/$component.pid" || return 1
 case "$pid" in ''|*[!0-9]*) return 1;; esac
 exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || return 1
 case "$exe" in "$BASE"/releases/*/"$binary") return 0;; *) return 1;; esac
}
start_panel() {
 if read_pid; then return; fi
 read -r address < "$STATE/listen"
 set -- "$BASE/current/omrkeen" serve -state "$STATE" -engine "$BASE/current/mqvpn" -listen "$address"
 if test -f "$STATE/start-saved" || test "${resume:-0}" = 1; then set -- "$@" -start-saved; fi
 "$@" >"$RUN/start.log" 2>&1 </dev/null &
 pid=$!
 printf '%s\n' "$pid" > "$RUN/panel.pid"
 sleep 1
 if ! read_pid; then cat "$RUN/start.log" >&2; return 1; fi
}
start_socks() {
 if ! test -f "$STATE/socks-enabled" || read_pid socks; then return; fi
 "$BASE/current/omrkeen-socks" -listen 127.0.0.1:1089 >"$RUN/socks.log" 2>&1 </dev/null &
 printf '%s\n' "$!" > "$RUN/socks.pid"
 sleep 1
 if ! read_pid socks; then cat "$RUN/socks.log" >&2; return 1; fi
}
stop_component() {
 name=$1
 if read_pid "$name"; then
  kill -TERM "$pid"
  n=0
  while read_pid "$name"; do
   n=$((n+1))
   if test "$n" -gt 20; then echo 'Panel still stopping; retry.' >&2; return 1; fi
   sleep 1
  done
 fi
 rm -f "$RUN/$name.pid"
}
policy_service() {
 if test -f "$STATE/policy.owner"; then
  sh "$BASE/current/policy.sh" "$1"
 fi
}
start_service() {
 policy_service start
 start_panel
 start_socks
}
stop_service() {
 policy_service stop
 stop_component socks
 stop_component panel
}
case "${1:-}" in
 start) start_service;;
 resume) resume=1; start_service;;
 stop|kill) stop_service;;
 restart) stop_service; start_service;;
 socks-on) touch "$STATE/socks-enabled"; start_socks;;
 socks-off) rm -f "$STATE/socks-enabled"; stop_component socks;;
 check|status) if read_pid; then echo 'running'; else echo 'stopped'; exit 1; fi;;
 *) echo "Usage: $0 start|stop|restart|status|socks-on|socks-off" >&2; exit 2;;
esac
