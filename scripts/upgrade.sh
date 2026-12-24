#!/bin/sh
set -eu
base=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
version=$(sed -n "s/^VERSION='\([0-9.]*\)'$/\1/p" "$base/src/liveguard")
exec sh "$base/releases/V$version/upgrade.sh" "$@"
