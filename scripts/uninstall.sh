#!/bin/sh
if [ -x /usr/sbin/liveguard ]; then
    exec /usr/sbin/liveguard uninstall
fi
printf '%s\n' '未找到 LiveGuard 命令。'
