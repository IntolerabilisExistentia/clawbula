# shellcheck shell=bash
# punch: a and b each sit behind their own NAT router (nftables masquerade +
# stateful filters that drop unsolicited inbound traffic). The
# lighthouse is on the "public" segment. The handshake goes through the
# lighthouse and the nodes must end up with a direct tunnel between the two
# NATs' public addresses, punched by both sides' probes after it. The NATs
# forget UDP flows after 15 s (NAT_UDP_TIMEOUT); idle tunnels are not kept
# alive (nothing goes between a and b while idle). After idling past that,
# a's first packet also sends b a punch request through the lighthouse (a
# resume after 25 s without receiving), so the same tunnel carries traffic
# again about a round trip later.
#
#   a(10.1.0.2) -- natA(10.1.0.1 | 203.0.113.10) --+
#                                                  +-- pub switch -- lighthouse(203.0.113.1)
#   b(10.2.0.2) -- natB(10.2.0.1 | 203.0.113.20) --+
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)
# Counts handshakes or rekeys, which log at debug.
LOG_LEVEL=debug

PUB=203.0.113
# UDP conntrack timeouts of the NAT routers (above the lighthouse interval,
# so the lighthouse tunnels stay mapped through their keepalives).
NAT_UDP_TIMEOUT=15

scenario_main() {
	sw_add pub
	ns_add lighthouse
	sw_attach pub lighthouse eth0 "$PUB.1/24"
	nat_router nat-a a 10.1.0 "$PUB.10"
	nat_router nat-b b 10.2.0 "$PUB.20"

	check "underlay: a reaches the lighthouse through its NAT" ping_once a "$PUB.1"
	check "underlay: b reaches the lighthouse through its NAT" ping_once b "$PUB.1"
	check "underlay: a cannot reach b's private address" not ping_once a 10.2.0.2

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_config lighthouse lighthouse=1
	local lhs="$OVL_NET.1=$PUB.1:$LH_PORT"
	node_config a port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs"
	node_config b port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs"

	# Direct path: data-sized datagrams from natA's public side to natB's
	# public address (the pings below are 1200-byte pings), and none of them
	# at the lighthouse.
	ctr_add nat-a a_to_b fwd ip daddr "$PUB.20" "$NEB_BIG"
	ctr_add nat-b b_to_a fwd ip daddr "$PUB.10" "$NEB_BIG"
	ctr_add lighthouse lh_data in "$NEB_BIG"
	# Anything from b's NAT that makes it all the way to a.
	ctr_add a from_natb in ip saddr "$PUB.20"
	# Anything at all between the two NATs (idle check).
	ctr_add nat-a a_to_b_any fwd ip daddr "$PUB.20" meta l4proto udp
	ctr_add nat-b b_to_a_any fwd ip daddr "$PUB.10" meta l4proto udp

	for n in lighthouse a b; do node_start "$n"; done
	must "a registered with the lighthouse (ping over clawbula)" wait_ping a "$OVL_NET.1" 15
	must "b registered with the lighthouse (ping over clawbula)" wait_ping b "$OVL_NET.1" 15

	# Unsolicited traffic from b's NAT to a's mapped port must not get in.
	nsx b bash -c "echo probe >/dev/udp/$PUB.10/$FIXED_PORT" 2>/dev/null
	nsx b bash -c "echo probe >/dev/udp/$PUB.10/$FIXED_PORT" 2>/dev/null
	sleep 0.3
	check "NAT sanity: unsolicited UDP to a's NAT mapping is dropped" ctr_le a from_natb 0

	must "a -> b through both NATs (hole punch) within 20s" wait_ping a "$OVL_NET.3" 20
	# The first packets may go through the lighthouse, until the probes
	# after the handshake proved the direct path.
	sleep 2
	ctr_reset lighthouse lh_data
	check "a -> b 20 pings, 0% loss" ping_n a "$OVL_NET.3" 20 1200
	check "b -> a 20 pings, 0% loss" ping_n b "$OVL_NET.2" 20 1200
	check "direct: natA forwarded a's data packets to natB's public address" ctr_ge nat-a a_to_b 20
	check "direct: natB forwarded b's data packets to natA's public address" ctr_ge nat-b b_to_a 20
	check "no data packets went through the lighthouse" ctr_le lighthouse lh_data 0
	serve b tcp 5001
	check "TCP 4 MiB a -> b through the punched path" xfer a "$OVL_NET.3" 5001 4194304

	# Idle: after the passive keepalives nothing goes between a and b (no
	# keepalive punches), and the NATs forget the flows.
	info "idle for $((14 + 2 * NAT_UDP_TIMEOUT)) s"
	sleep 14
	ctr_reset nat-a a_to_b_any
	ctr_reset nat-b b_to_a_any
	sleep $((2 * NAT_UDP_TIMEOUT))
	check "idle: nothing sent from a to b" ctr_le nat-a a_to_b_any 0
	check "idle: nothing sent from b to a" ctr_le nat-b b_to_a_any 0
	# Traffic resumes: a's first packets hit natB's closed filter, and the
	# punch request a sends along gets b punching one punch delay later.
	ctr_reset nat-a a_to_b
	ctr_reset nat-b b_to_a
	ctr_reset lighthouse lh_data
	local hs_a t0=$EPOCHREALTIME
	hs_a=$(handshakes a)
	must "a -> b again after idling past the NAT timeout within 5s (punch request)" wait_ping a "$OVL_NET.3" 5
	info "a -> b again $(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN{printf "%.2f", b-a}')s after resuming"
	check "same tunnel after the idle period (no new handshake)" test "$(handshakes a)" -eq "$hs_a"
	check "a -> b 20 pings after the idle period, 0% loss" ping_n a "$OVL_NET.3" 20 1200
	check "b -> a 20 pings after the idle period, 0% loss" ping_n b "$OVL_NET.2" 20 1200
	check "direct after the idle period: natA -> natB" ctr_ge nat-a a_to_b 20
	check "direct after the idle period: natB -> natA" ctr_ge nat-b b_to_a 20
	check "no data packets went through the lighthouse after the idle period" ctr_le lighthouse lh_data 0
}
