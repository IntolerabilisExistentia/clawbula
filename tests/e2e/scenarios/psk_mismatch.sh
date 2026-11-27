# shellcheck shell=bash
# psk_mismatch: lighthouse, a and b share the network pre-shared key. c has
# a valid certificate from the same CA but a different key. c must not get a
# tunnel to anyone, and neither the lighthouse nor a may send c anything:
# nft counters see c's handshake packets arrive and no UDP at all go back.
# Then c gets the right key by SIGHUP (a new node in the same process) and
# joins.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b c)

scenario_main() {
	lan_topology lighthouse a b c
	pki_ca
	psk_gen wrong
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_cert c "$OVL_NET.4/24"
	lighthouse_node psk=net
	std_node a port=$FIXED_PORT psk=net
	std_node b port=0 psk=net
	# c also knows a directly, so it knocks on a as well as the lighthouse.
	std_node c port=0 psk=wrong static="$OVL_NET.2=${UL[a]}:$FIXED_PORT"

	local n
	for n in lighthouse a; do
		ctr_add "$n" "${n}_hs_from_c" in ip saddr "${UL[c]}" "$NEB_HS_SIZED"
		ctr_add "$n" "${n}_udp_to_c" out ip daddr "${UL[c]}" meta l4proto udp
	done

	for n in lighthouse a b c; do node_start "$n"; done
	must "a reaches lighthouse" wait_ping a "$OVL_NET.1" 15
	must "a -> b over the shared key" wait_ping a "$OVL_NET.3" 15
	check "a -> b 10 pings, 0% loss" ping_n a "$OVL_NET.3" 10

	check "c (wrong key) cannot reach the lighthouse" not wait_ping c "$OVL_NET.1" 6
	check "c (wrong key) cannot reach a" not wait_ping c "$OVL_NET.2" 3
	check "a cannot reach c" not wait_ping a "$OVL_NET.4" 3
	info "handshakes from c: lighthouse $(ctr_get lighthouse lighthouse_hs_from_c), a $(ctr_get a a_hs_from_c)"
	check "c's handshakes reached the lighthouse" ctr_ge lighthouse lighthouse_hs_from_c 2
	check "c's handshakes reached a" ctr_ge a a_hs_from_c 2
	check "the lighthouse sent nothing to c" ctr_le lighthouse lighthouse_udp_to_c 0
	check "a sent nothing to c" ctr_le a a_udp_to_c 0

	local k
	k=$(psk_value net)
	check "no log or --test output contains the key" not grep -rqF -- "$k" "$RUN_DIR"/*.log
	k=$(psk_value wrong)
	check "no log or --test output contains c's key" not grep -rqF -- "$k" "$RUN_DIR"/*.log

	# The right key, by reload: the new node's handshakes use it at once.
	std_node c port=0 psk=net static="$OVL_NET.2=${UL[a]}:$FIXED_PORT"
	must "c's new config passes --test" node_configtest c
	local pid_c=${NODE_PID[c]}
	node_reload c
	check "after reload: c reaches the lighthouse" wait_ping c "$OVL_NET.1" 15
	check "after reload: c reaches a" wait_ping c "$OVL_NET.2" 15
	check "after reload: c reaches b" wait_ping c "$OVL_NET.3" 15
	check "c is still the same process" test "${NODE_PID[c]}" = "$pid_c"
	check "c still alive" node_alive c
}
