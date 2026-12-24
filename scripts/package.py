"""Build public files only. Run from project root."""
from pathlib import Path
import hashlib,re,sys,subprocess
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def generate(folder,v,channel='rc'):
    assert re.fullmatch(r'\d+\.\d+\.\d+',v) and channel in ['rc','stable']
    i=folder/'install.sh'
    assert f"RELEASE='{v}'" in i.read_text().splitlines()
    size=i.stat().st_size
    assert 0<size<=320000
    h=sha(i)
    (folder/'version.txt').write_text(f'{v} {channel} {size} {h}\n')
    b=folder/'lg.sh'
    b.write_text('#!/bin/sh\nhave(){ command -v "$1" >/dev/null 2>&1; }\n'+Path('src/online.sh').read_text().split('online()')[0]+f'v={v} channel={channel} s={size} h={h}\n'+Path('scripts/bootstrap.sh').read_text())
    subprocess.run(['sh','-n',b],check=True)
    return b
if __name__=='__main__':
    v=re.search(r"^VERSION='([\d.]+)'",Path('src/liveguard').read_text(),re.M)[1]
    folder=Path('releases/V'+v)
    b=generate(folder,v,*sys.argv[1:])
    url=f'https://github.com/mingeven/LiveGuard/releases/download/v{v}/lg.sh'
    prefix="""(umask 077; f=$(mktemp /tmp/lg.XXXXXX)||exit 1; trap 'rm -f "$f"' EXIT; """
    get='curl -q -4fsSL --proto =https --proto-redir =https -m 60 -o "$f" '+url
    check=f' && echo "{sha(b)}  $f"|sha256sum -c -'
    auto='u='+url+'; unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy; (if command -v curl >/dev/null;then '+get.replace(url,'"$u"')+';elif uclient-fetch --help 2>&1|grep -q -- -4;then timeout 65 uclient-fetch -4 -T 15 -O "$f" "$u";elif wget --version 2>&1|grep -q "^GNU Wget ";then timeout 65 wget --no-config -4 --https-only -t 1 -O "$f" "$u";else echo 请使用离线安装包;exit 1;fi)'
    (folder/'ONLINE.txt').write_text(prefix+auto+check+' && sh "$f")\n')
    (folder/'CURL.txt').write_text(prefix+get+f' && [ "$(wc -c < "$f")" -eq {b.stat().st_size} ] && sh -n "$f" && sh "$f")\n')
    (folder/'COMPAT.txt').write_text('Linux OpenWrt / ImmortalWrt / Kwrt · procd, ash, IPv4 HTTPS, sha256sum · Xray / sing-box · first install observe only\n')
    names='install.sh upgrade.sh uninstall.sh lg.sh version.txt ONLINE.txt CURL.txt COMPAT.txt'.split()
    (folder/'ONLINE-SHA256SUMS').write_text(''.join(sha(folder/n)+'  '+n+'\n' for n in names))
    print(v,b.stat().st_size,sha(b))
