# shellcheck shell=bash
# basic: lighthouse + two nodes on one L2 segment. The nodes only know the
# lighthouse via static_host_map; their handshake goes through it, its
# candidates and probes make the tunnel direct, and it carries ICMP and TCP.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

lh_saw_no_data() { ctr_le lighthouse lh_data 0 && ctr_le lighthouse lh_data_fwd 0; }

# The pings below are 1200-byte pings, whose datagrams are bigger than any
# handshake or control message (NEB_BIG).

scenario_main() {
	lan_topology lighthouse a b
	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	lighthouse_node
	std_node a port=0
	std_node b port=0

	# Direct path accounting: data-sized datagrams a -> b's underlay address,
	# and any data-sized datagram arriving at or crossing the lighthouse.
	ctr_add a a_to_b out ip daddr "${UL[b]}" "$NEB_BIG"
	ctr_add b b_to_a out ip daddr "${UL[a]}" "$NEB_BIG"
	ctr_add lighthouse lh_data in "$NEB_BIG"
	ctr_add lighthouse lh_data_fwd fwd "$NEB_ANY"

	node_start lighthouse
	node_start a
	node_start b

	must "a reaches lighthouse over clawbula" wait_ping a "$OVL_NET.1" 15
	must "b reaches lighthouse over clawbula" wait_ping b "$OVL_NET.1" 15
	check "a -> lighthouse 5 big pings" ping_n a "$OVL_NET.1" 5 1200
	check "counter sanity: lighthouse counted the pings addressed to it" ctr_ge lighthouse lh_data 5
	must "a -> b first ping (handshake through the lighthouse) within 15s" wait_ping a "$OVL_NET.3" 15
	# The first packets may go through the lighthouse, until the probes
	# after the handshake proved the direct path.
	sleep 1
	ctr_reset lighthouse lh_data
	ctr_reset lighthouse lh_data_fwd
	check "a -> b 20 pings, 0% loss" ping_n a "$OVL_NET.3" 20 1200
	check "b -> a 20 pings, 0% loss" ping_n b "$OVL_NET.2" 20 1200
	check "tunnel is direct: a sent >=20 data packets to b's underlay address" ctr_ge a a_to_b 20
	check "tunnel is direct: b sent >=20 data packets to a's underlay address" ctr_ge b b_to_a 20
	check "no data packets reached/crossed the lighthouse" lh_saw_no_data

	serve b tcp 5001
	serve a tcp 5001
	check "TCP 8 MiB a -> b, sha256 verified" xfer a "$OVL_NET.3" 5001 8388608
	check "TCP 8 MiB b -> a, sha256 verified" xfer b "$OVL_NET.2" 5001 8388608

	# clawbula status, through the control socket.
	check "status: a names itself, its device and both peers" status_ok a \
		's["name"] == "a" and s["device"] == "clawbula1" and peer("b") and peer("lighthouse")'
	check "status: the lighthouse is marked and direct" status_ok a \
		'peer("lighthouse")["lighthouse"] and peer("lighthouse")["remote"] == "'"${UL[lighthouse]}:$LH_PORT"'"'
	check "status: a -> b is direct, both ways counted (8 MiB each way)" status_ok a \
		'peer("b")["relay"] is None and peer("b")["remote"].startswith("'"${UL[b]}"':") and peer("b")["tx_bytes"] > 8388608 and peer("b")["rx_bytes"] > 8388608'
	check "status: what a sent to b, b received" status_ok b \
		'peer("a")["rx_bytes"] > 8388608 and peer("a")["latest_handshake"] <= s["now"]'
	check "status: the lighthouse knows a and b" status_ok lighthouse \
		's["am_lighthouse"] and s["known_hosts"] == 2'
	check "status: text output names the peers" eval 'node_status a | grep -q "^peer: b$"'
	node_stop a
	check "status: the socket is gone after a stops" not test -e "$RUN_DIR/a.sock"
}
