# shellcheck shell=bash
# Reusable topologies. Sourced by scenarios.

LAN_NET=192.168.50
OVL_NET=10.100.0

# lan_topology NAME...: one switch "lan", each named node in its own
# namespace attached as eth0. Addresses: lighthouse .1, then .2, .3, ...
# in the order given (lighthouse must be first if present).
# Sets UL[name]=underlay ipv4.
declare -A UL
lan_topology() {
	sw_add lan
	local i=1 n
	for n in "$@"; do
		ns_add "$n"
		sw_attach lan "$n" eth0 "$LAN_NET.$i/24"
		UL[$n]=$LAN_NET.$i
		i=$((i + 1))
	done
}

# std_node NAME IDX [node_config args...]: a regular node that knows the
# lighthouse (overlay .1, underlay UL[lighthouse]) through static_host_map.
std_node() {
	local name=$1
	shift
	node_config "$name" hosts="$OVL_NET.1" static="$OVL_NET.1=${UL[lighthouse]}:$LH_PORT" "$@"
}

lighthouse_node() {
	node_config lighthouse lighthouse=1 "$@"
}

# nat_router NAT NODE LAN PUBIP [IFC]: NODE behind its own NAT router NAT (on
# the "pub" switch with PUBIP; NODE's IFC, eth0 by default, gets LAN.2/24, the
# router LAN.1; the router is NODE's default gateway unless it has one).
# Masquerade plus stateful filters that drop unsolicited inbound traffic,
# like a home router. If NAT_UDP_TIMEOUT is set, the router forgets UDP
# flows after that many seconds (conntrack udp timeouts).
nat_router() {
	local nat=$1 node=$2 lan=$3 pubip=$4 ifc=${5:-eth0}
	ns_add "$nat"
	[[ " ${NS_LIST[*]} " == *" $node "* ]] || ns_add "$node"
	sw_attach pub "$nat" pub0 "$pubip/24"
	link_add "$nat" lan0 "$node" "$ifc"
	addr_add "$nat" lan0 "$lan.1/24"
	addr_add "$node" "$ifc" "$lan.2/24"
	ip -n "$node" route show default | grep -q . ||
		ip -n "$node" route add default via "$lan.1" dev "$ifc"
	nat_masquerade "$nat" pub0
	if [[ -n ${NAT_UDP_TIMEOUT:-} ]]; then
		nsx "$nat" sysctl -qw net.netfilter.nf_conntrack_udp_timeout="$NAT_UDP_TIMEOUT" \
			net.netfilter.nf_conntrack_udp_timeout_stream="$NAT_UDP_TIMEOUT" >/dev/null ||
			die "conntrack timeouts in $nat"
	fi
	nsx "$nat" nft -f - <<'EOF' || die "nft filter in $nat"
table inet e2efw {
	chain filter_fwd {
		type filter hook forward priority 0; policy accept;
		ct state established,related accept
		iifname "pub0" drop
	}
	# Like a home router: drop unsolicited WAN traffic to the router itself.
	# (Accepting it would confirm a conntrack entry for the peer's packets,
	# which then clashes with our own mapping and makes masquerade pick a new
	# source port, i.e. the router would behave like a symmetric NAT.)
	chain filter_in {
		type filter hook input priority 0; policy accept;
		ct state established,related accept
		iifname "pub0" meta l4proto udp drop
	}
}
EOF
}
