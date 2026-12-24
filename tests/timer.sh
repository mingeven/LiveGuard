#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Hide timeout even if the host has it. Only the Mac process identity read is simulated.
# Some ash builds resolve BusyBox applets even with an empty PATH.
unit=$(mktemp)
sed 's/^if ! have timeout; then$/if :; then/' src/observe.sh > "$unit"
. "$unit"
rm -f "$unit"
[ "$LG_TIMER" = internal ]
if [ ! -r /proc/$$/stat ];then
    stat_start() { kill -0 "$1" 2>/dev/null && echo "$1"; }
fi
timeout -s KILL 2 /bin/sh -c 'exit 0'
rc=0
timeout 1 /bin/sh -c 'exit 23' || rc=$?
test "$rc" = 23
echo PASS exit
value=$(printf hello | timeout 2 cat)
test "$value" = hello
echo PASS pipes
sleep 15 &
peer=$!
trap 'kill "$peer" 2>/dev/null || :' EXIT
rc=0
timeout -s KILL 1 sleep 4 || rc=$?
test "$rc" = 137
kill -0 "$peer"
echo PASS deadline-peer
timeout 1 sleep 4 &
j=$!
rc=0
wait "$j" || rc=$?
test "$rc" = 137
echo PASS background
timeout 3 /bin/sh -c 'sleep 1; echo finished' | grep -qx finished
echo PASS slow
