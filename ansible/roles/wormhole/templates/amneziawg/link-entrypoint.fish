#!/usr/bin/fish

# Node links: one point-to-point AmneziaWG interface per linked node, from
# /opt/amnezia/link/link-<peer>.conf. They run apart from the amneziawg
# container, so adding or removing a link never restarts client tunnels.
# The router container installs the rules and routes that use them.
#
# A link that fails to come up takes the container down after a pause, and
# Docker restarts it to try again (restart: unless-stopped).

set -l dir /opt/amnezia/link

# Interfaces left by a previous run of this container.
for iface in (ls /sys/class/net | string match 'link-*')
  ip link delete $iface >/dev/null 2>&1
end

set -l confs $dir/link-*.conf
if not set -q confs[1]
  echo "No node links on this node."
  exec sleep infinity
end

set -l failed
for conf in $confs
  set -l name (string replace -r '^.*/(.+)\.conf$' '$1' -- $conf)
  echo "Starting node link $name..."
  awg-quick up $conf
  or set -a failed $name
end

if set -q failed[1]
  echo "Node links failed to start: $failed. Restarting in 30s."
  sleep 30
  exit 1
end

echo "Node links up: "(string replace -r '^.*/(.+)\.conf$' '$1' -- $confs)
exec sleep infinity
