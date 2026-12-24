set -efu
umask 077
[ "$(id -u)" = 0 ] && [ -r /etc/openwrt_release ] && [ -x /sbin/procd ] || { echo '需要 OpenWrt 系列 root 终端';exit 1; }
have sha256sum || { echo '缺少 sha256sum，停止';exit 1; }
df -k /tmp | awk 'END{exit !($4+0>=1200)}' || { echo '/tmp 需要 1200 KiB';exit 1; }
d=$(mktemp -d /tmp/lg.XXXXXX)
trap 'rm -rf "$d"' EXIT
trap 'exit 1' HUP TERM INT
echo "目标 LiveGuard $v $channel"
case ${1-} in ''|--upgrade|--check|--migrate-legacy) ;;*) exit 2;;esac
if [ "$#" = 0 ] && [ -f /usr/sbin/liveguard ];then set -- --upgrade;fi
u=https://github.com/mingeven/LiveGuard/releases/download/v$v/install.sh
if ! fetch4 "$u" "$d/i" "$h";then
    case ${LG_MIRROR-} in https://?*) fetch4 "$LG_MIRROR/v$v/install.sh" "$d/i" "$h";;*)echo 请使用离线安装包;exit 1;;esac
fi
echo "校验 $s bytes SHA256"
[ "$(wc -c < "$d/i")" -eq "$s" ] && [ "$(sha256sum "$d/i"|cut -d' ' -f1)" = "$h" ] &&
    grep -Fxq "RELEASE='$v'" "$d/i" && sh -n "$d/i" || { echo '校验失败，保留原安装';exit 1; }
sh "$d/i" "$@"
echo '完成。liveguard status 查看状态，liveguard logs 查看日志。'
