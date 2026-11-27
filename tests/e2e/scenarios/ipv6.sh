# shellcheck shell=bash
# ipv6: IPv6-only underlay; dual-stack (v4+v6) overlay certs for lighthouse,
# a and b, and an IPv6-only overlay cert for c. a addresses the lighthouse by
# its v4 overlay IP, b and c by its v6 overlay IP.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b c)

UL6=fd00:50
OV6=fd00:100

scenario_main() {
	sw_add lan
	local i=1 n
	declare -gA UL6ADDR
	for n in lighthouse a b c; do
		ns_add "$n"
		sw_attach lan "$n" eth0 "$UL6::$i/64"
		UL6ADDR[$n]=$UL6::$i
		i=$((i + 1))
	done

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24,$OV6::1/64"
	node_cert a "$OVL_NET.2/24,$OV6::2/64"
	node_cert b "$OVL_NET.3/24,$OV6::3/64"
	node_cert c "$OV6::4/64"
	local lh="[${UL6ADDR[lighthouse]}]:$LH_PORT"
	node_config lighthouse lighthouse=1
	node_config a port=0 hosts="$OVL_NET.1" static="$OVL_NET.1=$lh"
	node_config b port=0 hosts="$OV6::1" static="$OV6::1=$lh"
	node_config c port=0 hosts="$OV6::1" static="$OV6::1=$lh"

	ctr_add a a_to_b out ip6 daddr "${UL6ADDR[b]}" "$NEB_ANY"
	ctr_add a a_to_c out ip6 daddr "${UL6ADDR[c]}" "$NEB_ANY"
	ctr_add a a_v4_ul out meta nfproto ipv4 meta l4proto udp

	for n in lighthouse a b c; do node_start "$n"; done

	must "a -> b over v6 overlay (first ping within 15s)" wait_ping a "$OV6::3" 15
	check "a -> b v6 overlay, 20 pings" ping_n a "$OV6::3" 20
	check "a -> b v4 overlay, 20 pings" ping_n a "$OVL_NET.3" 20
	check "b -> a v6 overlay, 20 pings" ping_n b "$OV6::2" 20
	check "b -> a v4 overlay, 20 pings" ping_n b "$OVL_NET.2" 20
	must "a -> c (v6-only cert) within 15s" wait_ping a "$OV6::4" 15
	# The tunnel starts through the lighthouse; the leader's move takes it
	# direct within a second.
	sleep 1
	check "c -> b (v6-only cert to dual-stack) within 15s" wait_ping c "$OV6::3" 15
	check "a -> c, 20 pings" ping_n a "$OV6::4" 20
	check "direct a -> b tunnel over the v6 underlay" ctr_ge a a_to_b 40
	check "direct a -> c tunnel over the v6 underlay" ctr_ge a a_to_c 20
	check "a sent no UDP over IPv4 underlay" ctr_le a a_v4_ul 0

	serve b tcp 5001
	check "TCP 8 MiB a -> b over v6 overlay, sha256 verified" xfer a "$OV6::3" 5001 8388608
	check "TCP 8 MiB a -> b over v4 overlay, sha256 verified" xfer a "$OVL_NET.3" 5001 8388608
	check "TCP 2 MiB c -> b over v6 overlay, sha256 verified" xfer c "$OV6::3" 5001 2097152
}
