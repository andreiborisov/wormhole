#!/usr/bin/fish

# Divert decrypted AWG client traffic into sing-box's TUN.
#
# nftables matches iifname awg-in (stable across ifindex changes) and sets
# mark 100. The fwmark ip rule is not ifindex-bound, but systemd-networkd
# still deletes it on restart (ManageForeignRoutingPolicyRules=yes).
# Table 100 routes bind to ifindex and die when awg-in or sb-awg-in is
# recreated. A single poll loop repairs whatever is missing.
#
# Table 100 is longest-prefix:
#   AWG connected prefixes -> awg-in  (LAN / client-to-client)
#   default                -> sb-awg-in
# DNS to .1 is local and never hits this table; nftables prerouting DNATs
# it to the TUN /30 peer so hijack-dns still sees the query.
#
# Node links and port forwards add their rules and routes as data, in
# /etc/wormhole/routing (rendered by Ansible): `rule <ip rule args>` and
# `route <ip route args>` lines. The same loop installs them, waits for the
# interfaces they name, and removes wormhole-managed leftovers: rules with a
# preference in the link id range and routes with ROUTE_PROTO.
#
# With egress shaping on, the loop also keeps cake as the WAN interface's
# root qdisc, at SHAPE_MBPS.
#
# The first poll loads nftables so the healthcheck can pass. amneziawg
# and sing-box wait on that, then create the interfaces later polls
# wait for — do not require those ifaces for healthy or compose
# deadlocks.

set -g AWG_IF awg-in
set -g TUN_IF sb-awg-in
set -g TABLE 100
set -g PREF 100
set -g MARK 100
# A full sync forks nft and ip several times (~40 ms of CPU, which a
# single-vCPU node feels), so once converged it runs every FULL_EVERY polls.
# In between, a fork-free sysfs read of every watched ifindex catches the
# common breakage (a container recreating an interface) within one poll.
set -g POLL_INTERVAL 2
set -g FULL_EVERY 5

set -g ROUTING_FILE /etc/wormhole/routing
set -g ROUTE_PROTO {{ awg_link.route_proto | int }}
set -g LINK_MIN {{ awg_link.id_base | int }}
set -g LINK_MAX {{ (awg_link.id_base | int) + (awg_link.id_count | int) - 1 }}

# Egress shaping (0: off). The cake qdisc gets ROUTE_PROTO in hex as its
# handle, so turning shaping off removes it and leaves a qdisc set by hand
# alone. tc reports cake's rate in bytes/s.
set -g SHAPE_MBPS {{ egress_shaping.mbps | int }}
set -g SHAPE_IF '{{ egress_shaping_interface }}'
set -g SHAPE_HANDLE (printf '%x:' $ROUTE_PROTO)
set -g SHAPE_RATE (math $SHAPE_MBPS \* 125000)

function nft_ok
  nft list table ip wormhole >/dev/null 2>&1
end

function apply_nftables
  echo "Applying nftables rules..."
  nft -f /etc/nftables/ruleset.nft
  or return 1
  echo "nftables applied."
end

function policy_ok
  string match -q "*fwmark*lookup $TABLE*" (ip -4 rule show pref $PREF)
end

function apply_policy
  echo "Installing fwmark $MARK lookup $TABLE pref $PREF..."
  while ip -4 rule del pref $PREF 2>/dev/null
  end
  ip -4 rule add fwmark $MARK lookup $TABLE pref $PREF
  or return 1
  echo "Policy applied:"
  ip -4 rule show pref $PREF
end

function interface_up --argument-names iface
  string match -qr '[,<]UP[,>]' (ip -o link show $iface 2>/dev/null)
end

function tun_up
  interface_up $AWG_IF; and interface_up $TUN_IF
end

function awg_lan_cidrs
  string split -f1 -- ' ' (ip -4 route show proto kernel dev $AWG_IF)
end

function routes_ok
  test (count (awg_lan_cidrs)) -gt 0
  or return 1
  string match -q "*default*dev $TUN_IF*" (ip -4 route show table $TABLE 2>/dev/null)
  or return 1
  for cidr in (awg_lan_cidrs)
    string match -q "*$cidr*dev $AWG_IF*" (ip -4 route show table $TABLE 2>/dev/null)
    or return 1
  end
end

function apply_routes
  set -l cidrs (awg_lan_cidrs)
  if test (count $cidrs) -eq 0
    echo "No LAN prefixes on $AWG_IF yet..."
    return 1
  end

  echo "Installing AWG divert (LAN $AWG_IF, else $TUN_IF table $TABLE)..."
  ip route flush table $TABLE 2>/dev/null

  for cidr in $cidrs
    ip route replace $cidr dev $AWG_IF table $TABLE
    or return 1
  end
  ip route replace default dev $TUN_IF table $TABLE
  or return 1
  echo "Routes applied:"
  ip -4 route show table $TABLE
end

# ── Routing state from ROUTING_FILE ───────────────────────────────────────────

# The arguments of every `<kind> …` line ("rule" or "route").
function routing_lines --argument-names kind
  test -f $ROUTING_FILE; or return 0
  string match -rg "^$kind\s+(\S.*?)\s*\$" <$ROUTING_FILE
end

# The word after KEY in a rule or route ("… table 231 …" -> 231).
function spec_value --argument-names spec key
  string match -rg "(?:^|\s)$key\s+(\S+)" -- $spec
end

# A route's destination: its first word, after any route type.
function spec_dst --argument-names spec
  set -l words (string split -n ' ' -- $spec)
  if contains -- $words[1] unreachable blackhole prohibit
    set -e words[1]
  end
  echo $words[1]
end

function rules_sync
  set -l wanted
  for spec in (routing_lines rule)
    set -l pref (spec_value $spec pref)
    set -l table (spec_value $spec lookup)
    set -a wanted $pref
    string match -qr "\slookup $table(\s|\$)" -- (ip -4 rule show pref $pref)
    and continue
    while ip -4 rule del pref $pref 2>/dev/null
    end
    ip -4 rule add (string split -n ' ' -- $spec)
    or return 1
    echo "Rule installed: $spec"
  end
  for pref in (ip -4 rule show | string match -rg '^(\d+):')
    if test $pref -lt $LINK_MIN -o $pref -gt $LINK_MAX; or contains -- $pref $wanted
      continue
    end
    while ip -4 rule del pref $pref 2>/dev/null
    end
    echo "Rule removed: pref $pref"
  end
end

function route_present --argument-names spec
  set -l table (spec_value $spec table)
  test -n "$table"; or set table main
  set -l dst (spec_dst $spec)
  test "$dst" = default; and set dst 0.0.0.0/0
  set -l dev (spec_value $spec dev)
  set -l lines (ip -4 route show table $table exact $dst proto $ROUTE_PROTO 2>/dev/null)
  if test -n "$dev"
    string match -qr "\sdev $dev(\s|\$)" -- $lines
  else
    string match -q 'unreachable*' -- $lines
  end
end

function routes_sync
  set -l failed 0
  set -l tables
  set -l main_dsts
  for spec in (routing_lines route)
    set -l table (spec_value $spec table)
    test -n "$table"; or set table main
    if test $table = main
      set -a main_dsts (string replace -r '/32$' '' -- (spec_dst $spec))
    else
      set -a tables $table
    end
    route_present $spec; and continue
    set -l dev (spec_value $spec dev)
    if test -n "$dev"; and not interface_up $dev
      # Installed once the interface exists.
      set failed 1
      continue
    end
    if ip -4 route replace (string split -n ' ' -- $spec) proto $ROUTE_PROTO
      echo "Route installed: $spec"
    else
      set failed 1
    end
  end
  for line in (ip -4 route show table all proto $ROUTE_PROTO 2>/dev/null)
    set -l table (spec_value $line table)
    test -n "$table"; or set table main
    if test $table = main
      set -l dst (spec_dst $line)
      contains -- $dst $main_dsts; and continue
      ip -4 route del $dst table main proto $ROUTE_PROTO 2>/dev/null
      and echo "Route removed: $dst"
    else if not contains -- $table $tables
      ip -4 route flush table $table proto $ROUTE_PROTO 2>/dev/null
      and echo "Routes removed: table $table"
    end
  end
  test $failed -eq 0
end

function routing_sync
  rules_sync; or return 1
  routes_sync
end

# ── Egress shaping ────────────────────────────────────────────────────────────

function shaping_root
  tc -j qdisc show dev $SHAPE_IF root 2>/dev/null
end

function shaping_ok
  set -l root (shaping_root)
  string match -q "*\"handle\":\"$SHAPE_HANDLE\"*" -- $root
  and string match -qr "\"bandwidth\":$SHAPE_RATE"'[,}]' -- $root
end

function apply_shaping
  echo "Shaping $SHAPE_IF egress to $SHAPE_MBPS Mbit/s with cake..."
  tc qdisc replace dev $SHAPE_IF root handle $SHAPE_HANDLE cake bandwidth {$SHAPE_MBPS}mbit besteffort
  or return 1
  tc qdisc show dev $SHAPE_IF root
end

# Removes the cake qdisc an earlier run set; the kernel attaches its default.
function clear_shaping
  test -n "$SHAPE_IF"; or return 0
  string match -q "*\"handle\":\"$SHAPE_HANDLE\"*" -- (shaping_root)
  or return 0
  tc qdisc del dev $SHAPE_IF root
  and echo "Shaping removed from $SHAPE_IF."
end

# Interfaces the routing file names (node links), watched like awg-in.
set -g ROUTING_IFS (routing_lines route | string match -rg '(?:^|\s)dev\s+(\S+)')
set -g ROUTING_ACTIVE (count (routing_lines rule) (routing_lines route))

function sync
  nft_ok; or apply_nftables
  policy_ok; or apply_policy
  # Node-link rules and routes, and shaping, don't wait for awg-in or the TUN.
  set -l other_status 0
  if test $ROUTING_ACTIVE -gt 0
    routing_sync; or set other_status 1
  end
  if test $SHAPE_MBPS -gt 0
    shaping_ok; or apply_shaping; or set other_status 1
  end
  tun_up; or return 1
  routes_ok; or apply_routes; or return 1
  return $other_status
end

# "<ifindex> …" for every watched interface, from sysfs; builtins only, no fork.
function ifindexes
  for iface in $AWG_IF $TUN_IF $ROUTING_IFS
    set -l idx -
    set -l f /sys/class/net/$iface/ifindex
    test -r $f; and read idx <$f
    printf '%s ' $idx
  end
end

# The table survives a container restart, so the loop's missing-table check
# alone would never load an updated ruleset (it waited for a reboot). Load
# it once up front: the file flushes and redefines the table in one atomic
# transaction, so live traffic never sees a half-applied ruleset.
apply_nftables

# Likewise clear managed rules and routes an older routing file left behind
# (a removed link, say), even when this one lists none.
routing_sync

# A change to SHAPE_MBPS restarts this container. Turned off, shaping is
# removed here; turned on, the first sync sets it.
test $SHAPE_MBPS -gt 0; or clear_shaping

echo "Waiting for $AWG_IF and $TUN_IF..."
set -l seen ''
set -l polls 0
while true
  set -l now (ifindexes)
  if test $polls -le 0; or test "$now" != "$seen"
    if sync
      set seen $now
      set polls $FULL_EVERY
    else
      set seen ''
      set polls 0
    end
  end
  set polls (math $polls - 1)
  sleep $POLL_INTERVAL
end
