# shellcheck shell=bash
# nat_move: a moves to another network behind another NAT while only b
# sends. a and b each sit behind a NAT router as in `punch`; a has a second
# interface behind a third one. a's own network change makes it probe from
# its new address and send b a punch request through the lighthouse; once b's NAT lets a
# in, a's keepalive moves b to a's new public address, on the same session
# (no handshake).
#
#   a eth0(10.1.0.2) -- natA(203.0.113.10) --+
#   a eth1(10.3.0.2) -- natC(203.0.113.30) --+-- pub switch -- lighthouse(203.0.113.1)
#   b      (10.2.0.2) -- natB(203.0.113.20) --+
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)
# Counts handshakes, which log at debug.
LOG_LEVEL=debug

PUB=203.0.113
NAT_UDP_TIMEOUT=15

scenario_main() {
	sw_add pub
	ns_add lighthouse
	sw_attach pub lighthouse eth0 "$PUB.1/24"
	nat_router nat-a a 10.1.0 "$PUB.10"
	nat_router nat-b b 10.2.0 "$PUB.20"
	nat_router nat-c a 10.3.0 "$PUB.30" eth1
	ip -n a addr flush dev eth1
	ip -n a link set eth1 down

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_config lighthouse lighthouse=1
	local lhs="$OVL_NET.1=$PUB.1:$LH_PORT"
	node_config a port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs"
	node_config b port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs"
	# b's data towards a's new public address.
	ctr_add nat-b b_to_c fwd ip daddr "$PUB.30" "$NEB_BIG"

	for n in lighthouse a b; do node_start "$n"; done
	must "a registered with the lighthouse" wait_ping a "$OVL_NET.1" 15
	must "b registered with the lighthouse" wait_ping b "$OVL_NET.1" 15
	must "a -> b through both NATs within 20s" wait_ping a "$OVL_NET.3" 20
	check "b -> a 20 pings, 0% loss" ping_n b "$OVL_NET.2" 20 1200
	local hs_a hs_b
	hs_a=$(handshakes a)
	hs_b=$(handshakes b)

	local plog="$RUN_DIR/ping-move.txt" ppid
	bg b ping -n -s 1200 -i 0.2 -c 150 -W 1 "$OVL_NET.2" >"$plog" 2>&1
	ppid=$BG_LAST
	sleep 1
	info "moving a from natA (eth0) to natC (eth1) while b pings a"
	ip -n a link set eth0 down
	ip -n a addr flush dev eth0
	ip -n a link set eth1 up
	ip -n a addr add 10.3.0.2/24 dev eth1
	ip -n a route add default via 10.3.0.1 dev eth1
	check "b -> a recovers within 5s" recovery_time b "$OVL_NET.2" 5
	[[ -n $RECOVERY ]] && info "first reply ${RECOVERY}s after the move"
	kill "$ppid" 2>/dev/null
	wait "$ppid" 2>/dev/null
	check "b -> a 20 pings after the move, 0% loss" ping_n b "$OVL_NET.2" 20 1200
	check "b sends to natC's public address" ctr_ge nat-b b_to_c 20
	check "a -> b 20 pings after the move, 0% loss" ping_n a "$OVL_NET.3" 20 1200
	check "no handshake for the move (a)" test "$(handshakes a)" -eq "$hs_a"
	check "no handshake for the move (b)" test "$(handshakes b)" -eq "$hs_b"
}
