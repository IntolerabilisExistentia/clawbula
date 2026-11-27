# shellcheck shell=bash
# relay: a and b live on two separate underlay segments with no route between
# them. The lighthouse is attached to both, and relays: the handshake and all
# traffic between a and b must flow through it.
#
#   a(192.168.61.2) --- net1 --- lighthouse(.61.1/.62.1) --- net2 --- b(192.168.62.2)
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

scenario_main() {
	sw_add net1
	sw_add net2
	local n
	for n in lighthouse a b; do ns_add "$n"; done
	sw_attach net1 lighthouse eth0 192.168.61.1/24
	sw_attach net2 lighthouse eth1 192.168.62.1/24
	sw_attach net1 a eth0 192.168.61.2/24
	sw_attach net2 b eth0 192.168.62.2/24

	check "underlay: a cannot reach b" not ping_once a 192.168.62.2
	check "underlay: b cannot reach a" not ping_once b 192.168.61.2

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_config lighthouse lighthouse=1
	node_config a port=0 hosts="$OVL_NET.1" static="$OVL_NET.1=192.168.61.1:$LH_PORT"
	node_config b port=0 hosts="$OVL_NET.1" static="$OVL_NET.1=192.168.62.1:$LH_PORT"

	# Relayed data: data-sized datagrams (1200-byte pings) from a to the
	# lighthouse, into and out of the lighthouse.
	ctr_add lighthouse relayed_in in "$NEB_BIG"
	ctr_add lighthouse relayed_out out "$NEB_BIG"
	ctr_add a a_relayed_out out ip daddr 192.168.61.1 "$NEB_BIG"

	for n in lighthouse a b; do node_start "$n"; done
	must "a registered with the lighthouse" wait_ping a "$OVL_NET.1" 15
	must "b registered with the lighthouse" wait_ping b "$OVL_NET.1" 15

	must "a -> b via the lighthouse within 30s" wait_ping a "$OVL_NET.3" 30
	check "a -> b 20 pings, 0% loss" ping_n a "$OVL_NET.3" 20 1200
	check "b -> a 20 pings, 0% loss" ping_n b "$OVL_NET.2" 20 1200
	check "a sent its data packets to the lighthouse" ctr_ge a a_relayed_out 20
	check "the lighthouse received relayed packets" ctr_ge lighthouse relayed_in 40
	check "the lighthouse forwarded relayed packets" ctr_ge lighthouse relayed_out 40
	serve b tcp 5001
	serve a tcp 5001
	check "TCP 4 MiB a -> b via the lighthouse, sha256 verified" xfer a "$OVL_NET.3" 5001 4194304
	check "TCP 4 MiB b -> a via the lighthouse, sha256 verified" xfer b "$OVL_NET.2" 5001 4194304
}
