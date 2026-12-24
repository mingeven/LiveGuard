#!/bin/sh
set -e
cd "$(dirname "$0")/.."
base=$(pwd)
release=$(sed -n "s/^VERSION='\([0-9.]*\)'$/\1/p" src/liveguard)
release_dir="releases/V$release"
export PATH="$base/tests/mocks:$PATH"
work=$(mktemp -d)
trap 'rc=$?; if [ "$rc" -ne 0 ] && [ -f "$work/result" ]; then tail -24 "$work/result" >&2; fi; rm -rf "$work"' EXIT
. ./src/observe.sh
. ./src/policy.sh
. ./src/control.sh
. ./src/audit.sh
. ./src/resources.sh
. ./src/monitor.sh
. ./tests/fixture.sh
make_installer() {
    sed -e "s|^ROOT=''|ROOT='$FS'|" -e "s|^FS=''|FS='$FS'|" \
        -e 's|internal-ready) is_running; return;;|internal-ready) [ -f "$FS/tmp/procd-running" ]; return;;|' \
        -e 's|if procd_unregistered \&\& ! is_running; then|if procd_unregistered \&\& [ ! -f "$FS/tmp/procd-running" ]; then|' \
        -e 's|for path in 1 2 3 4 5 6 7 8 9 10 11 12; do|for path in 1; do|' \
        -e 's|for i in 1 2 3 4 5 6 7 8 9 10 11 12; do|for i in 1; do|' \
        -e 's|^#!/bin/sh /etc/rc.common$|#!/bin/sh|' \
        -e "/^USE_PROCD=1/r $work/procd-stub" "$1" > "$2"
    # 测试副本的路径、就绪探针和 procd 桩改变了嵌入文件的长度。
    python3 - "$2" <<'MANIFEST'
from pathlib import Path
import re
import sys

p = Path(sys.argv[1])
bundle = p.read_bytes()
if b"PAYLOAD_BYTES=" in bundle:
    sizes = []
    for name in ("RUNTIME", "SERVICE", "CONF"):
        tag = f"LG_{name}_EOF".encode()
        payload = bundle.split(b"<<'" + tag + b"' || return 1\n", 1)[1]
        sizes.append(len(payload.split(tag + b"\n", 1)[0]))
    original = int(re.search(rb"^PAYLOAD_BYTES=(\d+)$", bundle, re.M)[1])
    limit = 100000 if b"RELEASE='2." in bundle else 102400
    assert original <= limit
    # Exclude only the bytes added by this fixture's procd stub and path rewrite
    # from the postflight limit; the original artifact itself is checked above.
    delta = sum(sizes) - original
    bundle = bundle.replace(f'[ "$logical" -le {limit} ]'.encode(),
                            f'[ "$((logical - ({delta})))" -le {limit} ]'.encode())
    bundle = re.sub(rb"^PAYLOAD_BYTES=\d+$", f"PAYLOAD_BYTES={sum(sizes)}".encode(), bundle, flags=re.M)
    sizes_text = " ".join(map(str, sizes))
    bundle = re.sub(rb'^PAYLOAD_SIZES="[^"]*"$', f'PAYLOAD_SIZES="{sizes_text}"'.encode(), bundle, flags=re.M)
    p.write_bytes(bundle)
MANIFEST
}
cat > "$work/procd-stub" <<'STUB_EOF'
case "$1" in
    restart) "$0" stop && "$0" start;exit $?;;
    enabled) [ -e "$LG_FIXTURE/tmp/procd-enabled" ]; exit $?;;
    enable) touch "$LG_FIXTURE/tmp/procd-enabled"; exit $?;;
    disable) rm -f "$LG_FIXTURE/tmp/procd-enabled"; exit $?;;
    start)
        printf 'start\n' >> "$LG_FIXTURE/service-operations"
        case "$LG_FIXTURE_FAIL" in
            1) exit 1;;
            once) [ -f "$LG_FIXTURE/failed-once" ] || { touch "$LG_FIXTURE/failed-once"; exit 1; };;
        esac
        mkdir -p "$LG_FIXTURE/proc/700"
        printf '/bin/sh\000/usr/sbin/liveguard\000daemon\000' > "$LG_FIXTURE/proc/700/cmdline"
        if [ -e "$LG_FIXTURE/duplicate-daemon" ]; then
            mkdir -p "$LG_FIXTURE/proc/701"
            cp "$LG_FIXTURE/proc/700/cmdline" "$LG_FIXTURE/proc/701/cmdline"
        fi
        if [ -e "$LG_FIXTURE/change-network" ]; then
            printf '192.0.2.8 external-change.test\n' >> "$LG_FIXTURE/etc/hosts"
        fi
        mkdir -p "$LG_FIXTURE/tmp/liveguard-v01"
        printf '700 (liveguard) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 301 0\n' > "$LG_FIXTURE/proc/700/stat"
        printf 'VmRSS: 2400 kB\n' > "$LG_FIXTURE/proc/700/status"
        printf '700 301\n' > "$LG_FIXTURE/tmp/liveguard-v01/daemon"
        version=$(sed -n "s/^VERSION='\\([0-9.]*\\)'$/\\1/p" "$LG_FIXTURE/usr/sbin/liveguard")
        case "$version" in 2.*) schedule="2 10 5 15 32 0";; *) schedule="3 5 15 60 300 0";; esac
        printf '700 301 %s %s\n' "$version" "$schedule" > "$LG_FIXTURE/tmp/liveguard-v01/schedule"
        mkdir -p "$LG_FIXTURE/proc/709"
        printf 'PPid: 700
VmRSS: 1600 kB
' > "$LG_FIXTURE/proc/709/status"
        printf '700 301 709
' > "$LG_FIXTURE/tmp/liveguard-v01/cycle"
        cut -d. -f1 "$LG_FIXTURE/proc/uptime" > "$LG_FIXTURE/tmp/liveguard-v01/last-sample"
        touch "$LG_FIXTURE/tmp/procd-running"; exit $?;;
    stop)
        [ ! -e "$LG_FIXTURE/stop-fails" ] || exit 1
        rm -f "$LG_FIXTURE/tmp/procd-running" "$LG_FIXTURE/proc/700/cmdline" "$LG_FIXTURE/proc/701/cmdline"; exit $?;;
esac
STUB_EOF
