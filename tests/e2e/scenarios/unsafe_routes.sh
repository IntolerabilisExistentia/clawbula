# shellcheck shell=bash
# unsafe_routes: b's cert carries unsafe network 10.200.0.0/24 and b routes
# to host h (10.200.0.2, plain Linux, no clawbula) behind it. a has
# tun.unsafe_routes 10.200.0.0/24 via b and must reach h. b's firewall lets
# traffic to 10.200.0.0/24 in via local_cidr.
# Negative check: a also routes 10.201.0.0/24 (host h2, also behind b) via b,
# but that network is neither in b's cert nor in b's firewall local_cidr, so
# it must not get through.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

scenario_main() {
	lan_topology lighthouse a b
	ns_add h
	ns_add h2
	link_add b uns0 h eth0
	addr_add b uns0 10.200.0.1/24
	addr_add h eth0 10.200.0.2/24
	ip -n h route add default via 10.200.0.1
	link_add b uns1 h2 eth0
	addr_add b uns1 10.201.0.1/24
	addr_add h2 eth0 10.201.0.2/24
	ip -n h2 route add default via 10.201.0.1
	forwarding_on b

	CA_UNSAFE_NETWORKS=10.200.0.0/16
	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24" "" 10.200.0.0/24
	lighthouse_node
	std_node a port=0 unsafe="10.200.0.0/24@$OVL_NET.3" unsafe="10.201.0.0/24@$OVL_NET.3"
	std_node b port=0 fw="any:any:host=any" fw="any:any:host=any,local_cidr=10.200.0.0/24" \
		fw_out="any:any:host=any" fw_out="any:any:host=any,local_cidr=10.200.0.0/24"

	ctr_add h h_from_a in ip saddr "$OVL_NET.2"
	ctr_add h2 h2_from_a in ip saddr "$OVL_NET.2"

	for n in lighthouse a b; do node_start "$n"; done
	must "a -> b over clawbula" wait_ping a "$OVL_NET.3" 15
	check "a has a kernel route for 10.200.0.0/24 into the tun" \
		bash -c "ip -n a route get 10.200.0.2 | grep -q 'dev clawbula1'"
	must "a -> h (10.200.0.2) through b within 15s" wait_ping a 10.200.0.2 15
	check "a -> h 20 pings, 0% loss" ping_n a 10.200.0.2 20
	check "h saw packets from a's overlay address (no NAT on b)" ctr_ge h h_from_a 20
	check "h -> a (initiated from behind b) 10 pings" ping_n h "$OVL_NET.2" 10
	serve h tcp 5001
	check "TCP 4 MiB a -> h, sha256 verified" xfer a 10.200.0.2 5001 4194304
	check "a -> h2 (10.201.0.2, not in b's cert) is not delivered" not wait_ping a 10.201.0.2 3
	check "h2 saw nothing from a" ctr_le h2 h2_from_a 0
}
