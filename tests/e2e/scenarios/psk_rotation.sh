# shellcheck shell=bash
# psk_rotation: the three-step pre-shared key rotation with SIGHUPs while a
# pings b the whole time. Keys are written inline (psk.keys) here.
#   1. add k2 as a secondary everywhere
#   2. promote k2 everywhere
#   3. remove k1 everywhere
# Every SIGHUP builds a new node, so every step closes the tunnels and makes
# them again (with the current primary key). Handshakes between a and b are
# counted with nft at b; a must reach b again within 2 s after each step,
# and only a few pings may be lost per step.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

NODES=(lighthouse a b)
STEP=0

# reloads_at_least N: every node has run N reloads.
reloads_at_least() {
	local n
	for n in "${NODES[@]}"; do
		(($(grep -c ' config reloaded ' "${NODE_LOG[$n]}") >= $1)) || return 1
	done
}

# all_keys KEYS: rewrite every config with psk_inline=KEYS and SIGHUP all.
all_keys() {
	local n
	lighthouse_node psk_inline="$1"
	std_node a port=0 psk_inline="$1"
	std_node b port=0 psk_inline="$1"
	for n in "${NODES[@]}"; do
		node_configtest "$n" || die "$n: config with keys $1 rejected by --test"
	done
	for n in "${NODES[@]}"; do node_reload "$n"; done
	STEP=$((STEP + 1))
	wait_until 5 reloads_at_least "$STEP" || fail "not every node reloaded for keys [$1]"
	info "keys [$1] loaded everywhere"
}

ab_handshakes() { echo $(($(ctr_get b hs_from_a) + $(ctr_get b hs_to_a))); }
# more_handshakes_than N
more_handshakes_than() { (($(ab_handshakes) > $1)); }

# step DESC KEYS: one rotation step; a and b make a new tunnel.
step() {
	local desc=$1 keys=$2 h
	h=$(ab_handshakes)
	all_keys "$keys"
	check "$desc: a reaches b again within 2s" wait_until 2 ping_once a "$OVL_NET.3"
	check "$desc: a and b handshook again" wait_until 5 more_handshakes_than "$h"
	sleep 5
}

scenario_main() {
	lan_topology lighthouse a b
	pki_ca
	psk_gen k1
	psk_gen k2
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	lighthouse_node psk_inline=k1
	std_node a port=0 psk_inline=k1
	std_node b port=0 psk_inline=k1

	# Handshake-sized datagrams; only small pings flow here.
	ctr_add b hs_from_a in ip saddr "${UL[a]}" "$NEB_HS_SIZED"
	ctr_add b hs_to_a out ip daddr "${UL[a]}" "$NEB_HS_SIZED"

	local n
	for n in "${NODES[@]}"; do node_start "$n"; done
	must "a -> b tunnel up on k1" wait_ping a "$OVL_NET.3" 15
	check "b -> a works" ping_n b "$OVL_NET.2" 5

	local plog="$RUN_DIR/ping-rotation.txt"
	# 50s of pings at 20/s across all three steps.
	bg a ping -n -i 0.05 -c 1000 -W 1 "$OVL_NET.3" >"$plog" 2>&1
	local ppid=$BG_LAST
	sleep 2

	step "step 1 (k2 added)" k1,k2
	step "step 2 (k2 primary)" k2,k1
	step "step 3 (k1 removed)" k2
	# The tunnel is on k2 now: the new nodes see no reason to handshake.
	local h
	h=$(ab_handshakes)
	sleep 6
	check "no more handshakes a<->b once the tunnel is back" test "$(ab_handshakes)" -eq "$h"

	wait "$ppid" 2>/dev/null
	local stats loss
	stats=$(grep -E 'packets transmitted' "$plog")
	info "ping across the rotation: $stats"
	loss=$(awk '{for (i = 1; i <= NF; i++) if ($i ~ /%$/) {sub(/%/, "", $i); print $i}}' <<<"$stats")
	# Nine reloads, each costing a few pings at most.
	check "at most 3% of the pings lost across the rotation (got ${loss:-?}%)" awk -v l="${loss:-100}" 'BEGIN{exit !(l <= 3)}'

	check "a -> b after the rotation" ping_n a "$OVL_NET.3" 10
	check "b -> lighthouse after the rotation" ping_n b "$OVL_NET.1" 5
	check "every node reloaded three times" reloads_at_least 3
	for n in "${NODES[@]}"; do
		check "$n still the same process" node_alive "$n"
	done
	local k
	k=$(psk_value k1)
	check "no log or --test output contains k1" not grep -rqF -- "$k" "$RUN_DIR"/*.log
}
