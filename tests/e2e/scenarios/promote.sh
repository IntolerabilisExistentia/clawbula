# shellcheck shell=bash
# promote: path classes. a and b reach each other on three paths:
#   public:   through their NAT routers on the "public" segment (where the
#             lighthouse sees b: natB's public address), hole punched;
#   static:   a routed segment through router rt, b's address on it in a's
#             static_host_map (10.99.0.3) and in b's candidates: private
#             for both;
#   LAN:      a shared segment, on-link for both (172.16.0.0/24), b's
#             address on it in a's static_host_map and b's candidates too.
# The static and LAN paths start blocked by nft on a,
# so the tunnel comes up on the external path. Opening the static path must
# move it there, opening the LAN must move it on to the LAN, and it must
# stay there (no data on the other paths, no flapping) during a ping and
# iperf3 run with both sides sending.
#
#   a(10.1.0.2) -- natA(203.0.113.10) --+-- pub -- lighthouse(203.0.113.1)
#   b(10.2.0.2) -- natB(203.0.113.20) --+
#   a(10.98.0.2) -- rt(10.98.0.1 | 10.99.0.1) -- b(10.99.0.3)
#   a(172.16.0.2) ---------- lan ---------- b(172.16.0.3)
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

PUB=203.0.113

# block NS IFACE on|off: drop everything on one interface of NS.
block() {
	local ns=$1 ifc=$2 t="e2eblk_$2"
	if [[ $3 == on ]]; then
		nsx "$ns" nft -f - <<EOF || die "nft block $ifc in $ns"
table inet $t {
	chain in { type filter hook input priority -400; policy accept; iifname "$ifc" drop; }
	chain out { type filter hook output priority -400; policy accept; oifname "$ifc" drop; }
}
EOF
	else
		nsx "$ns" nft delete table inet "$t" || die "nft unblock $ifc in $ns"
	fi
}

# iperf_run NS DST OUT: a 10 s iperf3 TCP run, JSON to OUT.
iperf_run() {
	timeout 30 ip netns exec "$1" iperf3 -c "$2" -t 10 -J >"$3" 2>&1 &&
		grep -q '"bits_per_second"' "$3"
}

# changes NODE PEER_OVERLAY_IP: remote changes (moves and deaths)
# of NODE's tunnel to the peer, from its log.
changes() {
	local n
	n=$(grep -E 'path (switched|died, switched)' "${NODE_LOG[$1]}" | grep -c "$2")
	echo "$n"
}

scenario_main() {
	sw_add pub
	ns_add lighthouse
	sw_attach pub lighthouse eth0 "$PUB.1/24"
	nat_router nat-a a 10.1.0 "$PUB.10"
	nat_router nat-b b 10.2.0 "$PUB.20"
	# The static path: a routed segment through rt.
	ns_add rt
	forwarding_on rt
	link_add a eth2 rt ra
	link_add b eth1 rt rb
	addr_add a eth2 10.98.0.2/24
	addr_add rt ra 10.98.0.1/24
	addr_add rt rb 10.99.0.1/24
	addr_add b eth1 10.99.0.3/24
	ip -n a route add 10.99.0.0/24 via 10.98.0.1
	ip -n b route add 10.98.0.0/24 via 10.99.0.1
	# The LAN.
	sw_add lan
	sw_attach lan a eth1 172.16.0.2/24
	sw_attach lan b eth2 172.16.0.3/24
	block a eth1 on
	block a eth2 on

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_config lighthouse lighthouse=1
	local lhs="$OVL_NET.1=$PUB.1:$LH_PORT"
	# The LAN and static segments are veths without the default route,
	# which are not used by default: opt them in (on top of the default).
	local ifs=$'[lighthouse.local_allow_list.interfaces]\n"eth[0-9]+" = true\n'
	node_config a port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs" \
		static="$OVL_NET.3=10.99.0.3:$FIXED_PORT,172.16.0.3:$FIXED_PORT" extra="$ifs"
	node_config b port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs" extra="$ifs"

	# Data-sized datagrams (1200-byte pings, TCP) per path and direction.
	ctr_add nat-a ext_ab fwd ip daddr "$PUB.20" "$NEB_BIG"
	ctr_add nat-b ext_ba fwd ip daddr "$PUB.10" "$NEB_BIG"
	ctr_add a static_ab out oifname eth2 ip daddr 10.99.0.3 "$NEB_BIG"
	ctr_add b static_ba out oifname eth1 ip daddr 10.98.0.2 "$NEB_BIG"
	ctr_add a lan_ab out oifname eth1 ip daddr 172.16.0.3 "$NEB_BIG"
	ctr_add b lan_ba out oifname eth2 ip daddr 172.16.0.2 "$NEB_BIG"

	local n
	for n in lighthouse a b; do node_start "$n"; done
	must "a registered with the lighthouse" wait_ping a "$OVL_NET.1" 15
	must "b registered with the lighthouse" wait_ping b "$OVL_NET.1" 15
	must "a -> b tunnel up (static and LAN blocked)" wait_ping a "$OVL_NET.3" 30
	# It starts through the lighthouse, until the probes after the
	# handshake proved the external path.
	sleep 2
	check "a -> b 20 pings over the external path" ping_n a "$OVL_NET.3" 20 1200
	check "external: a's data went through the NATs" ctr_ge nat-a ext_ab 20
	check "external: b's data went through the NATs" ctr_ge nat-b ext_ba 20

	# Both sides ping each other from now on.
	bg a ping -n -q -i 0.05 -s 1200 -w 170 "$OVL_NET.3" >"$RUN_DIR/ping-a.txt" 2>&1
	local pa=$BG_LAST
	bg b ping -n -q -i 0.05 -s 1200 -w 170 "$OVL_NET.2" >"$RUN_DIR/ping-b.txt" 2>&1
	local pb=$BG_LAST

	# The moves from here on (the one off the lighthouse came before).
	local ca0 cb0
	ca0=$(changes a "$OVL_NET.3")
	cb0=$(changes b "$OVL_NET.2")

	# ---- static beats external
	info "opening the static path"
	block a eth2 off
	check "a sends data on the static path within 45s" wait_until 45 ctr_ge a static_ab 50
	check "b follows onto the static path" wait_until 10 ctr_ge b static_ba 50
	sleep 1
	ctr_reset nat-a ext_ab
	ctr_reset nat-b ext_ba
	sleep 2
	check "nothing on the external path any more (a)" ctr_le nat-a ext_ab 0
	check "nothing on the external path any more (b)" ctr_le nat-b ext_ba 0
	check "the LAN is still blocked (nothing sent there)" ctr_le a lan_ab 0

	# ---- the LAN beats static
	info "opening the LAN"
	block a eth1 off
	check "a sends data on the LAN within 90s" wait_until 90 ctr_ge a lan_ab 50
	check "b sends data on the LAN" wait_until 10 ctr_ge b lan_ba 50
	sleep 2

	# ---- and it stays there under load
	for n in ext_ab; do ctr_reset nat-a "$n"; done
	ctr_reset nat-b ext_ba
	ctr_reset a static_ab
	ctr_reset b static_ba
	local lan0
	lan0=$(ctr_get a lan_ab)
	bg b iperf3 -s -1 >/dev/null 2>&1
	sleep 0.5
	check "iperf3 TCP a -> b over the tunnel (10s)" iperf_run a "$OVL_NET.3" "$RUN_DIR/iperf.json"
	check "a -> b 100 pings, 0% loss" ping_n a "$OVL_NET.3" 100 1200
	check "the LAN carried the load" ctr_ge a lan_ab $((lan0 + 1000))
	check "no data on the static path under load (a)" ctr_le a static_ab 0
	check "no data on the static path under load (b)" ctr_le b static_ba 0
	check "no data on the external path under load (a)" ctr_le nat-a ext_ab 0
	check "no data on the external path under load (b)" ctr_le nat-b ext_ba 0

	local ca cb
	ca=$(($(changes a "$OVL_NET.3") - ca0))
	cb=$(($(changes b "$OVL_NET.2") - cb0))
	info "remote changes: a=$ca b=$cb"
	# Either side may decide a move (the other follows by roaming, which
	# is not counted): at most one decision per path each.
	check "a moved at most twice (external -> static -> LAN), no flapping" test "$ca" -le 2
	check "b moved at most twice, no flapping" test "$cb" -le 2
	kill -INT "$pa" "$pb" 2>/dev/null
	wait "$pa" "$pb" 2>/dev/null
	info "background pings: a: $(grep -E 'transmitted' "$RUN_DIR/ping-a.txt") b: $(grep -E 'transmitted' "$RUN_DIR/ping-b.txt")"
}
