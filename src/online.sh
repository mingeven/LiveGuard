fetch4() (
    u=$1 f=$2
    unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
    ulimit -f 640 || exit 1
    for n in 1 2; do
        echo "下载 $u ($n/2)" >&2
        if have curl; then
            curl -q -4 -fsSL --proto =https --proto-redir =https --connect-timeout 8 --max-time 60 -o "$f" "$u" && exit 0
        elif have timeout && wget --version 2>&1|grep -q '^GNU Wget '; then
            timeout 65 wget --no-config -4 --https-only -T 15 -t 1 -O "$f" "$u" && exit 0
        elif [ -n "$3" ] && have timeout && uclient-fetch --help 2>&1|grep -q -- '-4'; then
            timeout 65 uclient-fetch -4 -T 15 -O "$f" "$u" && exit 0
        else echo '缺少可信 IPv4 HTTPS 下载器，请离线安装' >&2;exit 1;fi
    done
    echo '下载失败，请检查 DNS/TLS/HTTP 或超时' >&2;exit 1
)
online() (
    set -ef
    umask 077
    d=$(mktemp -d /tmp/lg.XXXXXX)
    trap 'rm -rf "$d"' EXIT
    trap 'exit 1' INT TERM HUP
    base=https://github.com/mingeven/LiveGuard/releases
    p=latest/download
    if [ -n "$2" ];then
        case "$2" in *[!0-9.]*|*..*) exit 2;;esac
        p=download/v$2
    fi
    fetch4 "$base/$p/version.txt" "$d/v" '' || { echo "无法获取清单，可能尚无稳定版";exit 1; }
    awk 'NR!=1||NF!=4||$1!~/^[0-9]+\.[0-9]+\.[0-9]+$/||$2!~/^(stable|rc)$/||$3!~/^[0-9]+$/||$3<1||$3>320000||length($4)!=64||$4~/[^0-9a-f]/{exit 1}' "$d/v"
    read -r v c s h < "$d/v"
    echo "本机 $VERSION 发行 $v $c"
    if [ -z "$2" ];then [ "$c" = stable ] || { echo 拒绝自动选择候选版;exit 1; };else [ "$v" = "$2" ];fi
    awk -v a="$VERSION" -v b="$v" 'BEGIN{split(a,x,"[.]");split(b,y,"[.]");for(i=1;i<=3;i++)if(x[i]+0!=y[i]+0)exit(x[i]+0>y[i]+0)}' || { echo 无新版本;exit 0; }
    [ "$v" != "$VERSION" ] || { echo 版本一致;exit 0; }
    echo 有新版本
    [ "$1" = upgrade ] || exit 0
    fetch4 "$base/download/v$v/install.sh" "$d/i" "$h"
    [ "$(wc -c < "$d/i")" -eq "$s" ] && [ "$(sha256sum "$d/i"|cut -d' ' -f1)" = "$h" ] &&
    grep -Fxq "RELEASE='$v'" "$d/i" || { echo 校验失败;exit 1; }
    sh "$d/i" --upgrade
)
