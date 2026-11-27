# shellcheck shell=bash
# firewall: b allows ICMP from anyone but TCP only on port 8080 and only from
# group "admin" (a); c is in group "guest". b uses inbound_action: reject, so
# blocked TCP gets an RST and blocked UDP an ICMP unreachable, quickly. c uses
# the default drop action, so blocked traffic to c times out.
# Listeners exist on every probed port, so a refusal can only come from the
# clawbula firewall, never from the kernel.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b c)

scenario_main() {
	lan_topology lighthouse a b c
	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24" admin
	node_cert b "$OVL_NET.3/24" server
	node_cert c "$OVL_NET.4/24" guest
	lighthouse_node
	std_node a port=0
	std_node b port=0 fw_action=reject fw="icmp:any:host=any" fw="tcp:8080:groups=admin"
	std_node c port=0 fw_action=drop fw="icmp:any:host=any"

	for n in lighthouse a b c; do node_start "$n"; done
	serve b tcp 8080 8081
	serve b udp 9000
	serve c tcp 8080

	local B=$OVL_NET.3 C=$OVL_NET.4
	must "a -> b ping (icmp allowed from any)" wait_ping a "$B" 15
	must "c -> b ping (icmp allowed from any)" wait_ping c "$B" 15
	must "a -> c ping (icmp allowed from any)" wait_ping a "$C" 15

	check "a(admin) -> b tcp/8080 allowed" expect_tcp a "$B" 8080 open 2
	check "a(admin) -> b tcp/8080 data transfer" xfer a "$B" 8080 1048576
	check "c(guest) -> b tcp/8080 rejected with RST within 1s" expect_tcp c "$B" 8080 refused 1
	check "a(admin) -> b tcp/8081 (port not allowed) rejected with RST within 1s" expect_tcp a "$B" 8081 refused 1
	check "a -> b udp/9000 rejected with ICMP unreachable within 1.5s" expect_udp a "$B" 9000 unreach 1.5
	check "c -> b udp/9000 rejected with ICMP unreachable within 1.5s" expect_udp c "$B" 9000 unreach 1.5
	check "a -> c tcp/8080 silently dropped (drop action): connect times out" expect_tcp a "$C" 8080 timeout 2
	check "b -> c tcp/8080 silently dropped (drop action): connect times out" expect_tcp b "$C" 8080 timeout 2
	# The connection a -> b:8080 must still work after all the rejects.
	check "a(admin) -> b tcp/8080 still allowed afterwards" expect_tcp a "$B" 8080 open 2
}
