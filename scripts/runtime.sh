#!/bin/sh
# Only import the read-only collectors, lock, service identity and precise IPv4 actions.
# Earlier controllers stay available to historical regression tests, never the daemon.
set -e
cat src/liveguard
sed '/^runtime_sample()/,/^}/d; /^network_sample()/,$d' src/observe.sh
sed -n '/^zone_networks()/,/^}/p; /^small_number()/,/^}/p' src/policy.sh
sed '/^native_restart_ready()/,$d' src/control.sh
sed -n '/^refresh_dns()/,/^}/p' src/control.sh
sed '/^audit_mounts()/,$d' src/audit.sh
sed -n '/^observing()/,/^}/p' src/monitor.sh
sed -n '/^quick_peer()/,/^}/p; /^quick_ss()/,/^}/p' src/reconnect.sh
sed '/^quick_json()/,$d' src/reconnect-methods.sh
sed '/^manual()/,$d' src/main.sh
cat src/online.sh src/v2-udp.sh src/v2-input.sh src/v2-engine.sh src/v2-repair.sh src/v2-service.sh
