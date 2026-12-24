#!/bin/sh
set -eu
v=$(sed -n "s/^VERSION='\([0-9.]*\)'$/\1/p" src/liveguard)
folder="releases/V$v"
test -n "$v"
LG_PUBLIC=1 sh scripts/build-release.sh
python3 -B tests/v2-cases.py > cases.log
python3 -B tests/udp-cases.py > udp.log
grep -qx 'TOTAL 60' cases.log
grep -qx 'TOTAL 24' udp.log
/bin/dash tests/timer.sh
if command -v busybox >/dev/null;then busybox ash tests/timer.sh;fi
/bin/dash tests/no-timeout.sh
/bin/dash tests/online.sh > install.log
test "$(grep '^PASS I' install.log|sort -u|wc -l)" -eq 19
cp README.md CHANGELOG.md TEST-REPORT.md "$folder/"
cd "$folder"
for f in *.sh;do /bin/dash -n "$f";done
test "$(grep '^PAYLOAD_BYTES=' install.sh|cut -d= -f2)" -le 100000
shasum -a 256 *.sh *.txt *.md > SHA256SUMS
shasum -a 256 -c SHA256SUMS
