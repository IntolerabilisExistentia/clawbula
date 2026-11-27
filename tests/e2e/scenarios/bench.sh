# shellcheck shell=bash
# bench: throughput / packet rate / latency between a and b over clawbula,
# with the raw veth underneath as the reference. a and b are connected by a
# single veth pair and know each other via static_host_map (no lighthouse).
#
# Tunables: BENCH_TIME (seconds per iperf run, default 10), BENCH_MTU (tun
# mtu, default 1300), BENCH_ROUTINES (clawbula `routines`, default unset),
# BENCH_OFFLOADS (0|1: tun.use_offloads + listen.udp_offloads, default unset),
# BENCH_UDP_LEN (UDP payload bytes for the pps test, default 64),
# BENCH_OUT (also write the result table to this file).
ROLES=(a b)
OVL_NET=10.100.0

BENCH_TIME=${BENCH_TIME:-10}
BENCH_MTU=${BENCH_MTU:-1300}
BENCH_UDP_LEN=${BENCH_UDP_LEN:-64}
BF="$E2E_DIR/lib/benchfmt.py"
CLK_TCK=$(getconf CLK_TCK)

# cpu_begin / cpu_end: CPU use of the clawbula processes over a measurement.
cpu_begin() {
	CPU_T0=$EPOCHREALTIME
	CPU_A0=$(python3 "$BF" cputicks "${NODE_PID[a]}")
	CPU_B0=$(python3 "$BF" cputicks "${NODE_PID[b]}")
}
cpu_end() {
	local a1 b1
	a1=$(python3 "$BF" cputicks "${NODE_PID[a]}")
	b1=$(python3 "$BF" cputicks "${NODE_PID[b]}")
	CPU_STR=$(awk -v t0="$CPU_T0" -v t1="$EPOCHREALTIME" -v a0="$CPU_A0" -v a1="$a1" \
		-v b0="$CPU_B0" -v b1="$b1" -v hz="$CLK_TCK" \
		'BEGIN{w=t1-t0; printf "a %.0f%% / b %.0f%%", (a1-a0)/hz/w*100, (b1-b0)/hz/w*100}')
}

# iperf_run NAME DST ARGS...: run the iperf3 client in a, JSON into RUN_DIR.
iperf_run() {
	local name=${1//[^A-Za-z0-9_.-]/_} dst=$2
	shift 2
	timeout $((BENCH_TIME + 30)) ip netns exec a iperf3 -J -c "$dst" -t "$BENCH_TIME" "$@" \
		>"$RUN_DIR/$name.json" 2>"$RUN_DIR/$name.err"
	IPERF_RES=$(python3 "$BF" iperf "$RUN_DIR/$name.json") || {
		info "$name: $IPERF_RES $(head -c 300 "$RUN_DIR/$name.err")"
		return 1
	}
}

ping_run() {
	local name=${1//[^A-Za-z0-9_.-]/_} dst=$2
	timeout 60 ip netns exec a ping -n -q -i 0.01 -c 500 -W 1 "$dst" >"$RUN_DIR/$name.txt" 2>&1
	PING_RES=$(python3 "$BF" ping "$RUN_DIR/$name.txt")
}

# measure KIND LABEL: runs the raw and clawbula variant, appends a table row.
TABLE="$RUN_DIR/bench.tsv"
row() { printf '%s\n' "$1" >>"$TABLE"; }

bench_pair() {
	local label=$1 kind=$2
	shift 2
	local raw neb cpu="" v
	case $kind in
	tcp)
		iperf_run "raw-$label" 10.9.0.2 "$@" || return 1
		read -r v _ <<<"$IPERF_RES"
		raw="$v Gbit/s"
		cpu_begin
		iperf_run "neb-$label" "$OVL_NET.2" "$@" || return 1
		cpu_end
		read -r v _ <<<"$IPERF_RES"
		neb="$v Gbit/s"
		cpu=$CPU_STR
		;;
	udp)
		local p l s
		iperf_run "raw-$label" 10.9.0.2 -u -b 0 -l "$BENCH_UDP_LEN" "$@" || return 1
		read -r p l s <<<"$IPERF_RES"
		raw="$(fmt_k "$p") pps rx ($l% loss, $(fmt_k "$s") tx)"
		cpu_begin
		iperf_run "neb-$label" "$OVL_NET.2" -u -b 0 -l "$BENCH_UDP_LEN" "$@" || return 1
		cpu_end
		read -r p l s <<<"$IPERF_RES"
		neb="$(fmt_k "$p") pps rx ($l% loss, $(fmt_k "$s") tx)"
		cpu=$CPU_STR
		;;
	ping)
		local mn av mx md ls
		ping_run "raw-$label" 10.9.0.2 || return 1
		read -r mn av mx md ls <<<"$PING_RES"
		raw="$mn/$av/$mx ms"
		cpu_begin
		ping_run "neb-$label" "$OVL_NET.2" || return 1
		cpu_end
		read -r mn av mx md ls <<<"$PING_RES"
		neb="$mn/$av/$mx ms ($ls% loss)"
		cpu=$CPU_STR
		;;
	esac
	row "$label"$'\t'"$raw"$'\t'"$neb"$'\t'"$cpu"
	info "$label: raw $raw | clawbula $neb | cpu $cpu"
}

fmt_k() { awk -v n="$1" 'BEGIN{ if (n>=1e6) printf "%.2fM", n/1e6; else printf "%.0fk", n/1e3 }'; }

scenario_main() {
	command -v iperf3 >/dev/null || die "iperf3 not installed"
	ns_add a
	ns_add b
	link_add a eth0 b eth0
	addr_add a eth0 10.9.0.1/24
	addr_add b eth0 10.9.0.2/24

	pki_ca
	node_cert a "$OVL_NET.1/24"
	node_cert b "$OVL_NET.2/24"
	local rt=()
	[[ -n ${BENCH_ROUTINES:-} ]] && rt+=(routines="$BENCH_ROUTINES")
	[[ -n ${BENCH_OFFLOADS:-} ]] && rt+=(offloads="$BENCH_OFFLOADS")
	node_config a port=$FIXED_PORT mtu="$BENCH_MTU" static="$OVL_NET.2=10.9.0.2:$FIXED_PORT" "${rt[@]}"
	node_config b port=$FIXED_PORT mtu="$BENCH_MTU" static="$OVL_NET.1=10.9.0.1:$FIXED_PORT" "${rt[@]}"
	node_start a
	node_start b
	must "a -> b tunnel up" wait_ping a "$OVL_NET.2" 15

	bg b iperf3 -s -p 5201 >"$RUN_DIR/iperf-server.log" 2>&1
	must "iperf3 server listening" wait_until 10 bash -c "ip netns exec b ss -Htln | grep -q ':5201 '"

	info "nproc $(nproc), $(awk -F': ' '/model name/{print $2; exit}' /proc/cpuinfo)"
	info "a=$(bin_label a) b=$(bin_label b) tun mtu=$BENCH_MTU routines=${BENCH_ROUTINES:-default} offloads=${BENCH_OFFLOADS:-default} time=${BENCH_TIME}s"
	row "test"$'\t'"raw veth"$'\t'"clawbula"$'\t'"clawbula CPU (% of one core)"

	check "TCP single stream" bench_pair "TCP 1 stream" tcp
	check "TCP 4 streams" bench_pair "TCP -P 4" tcp -P 4
	check "TCP single stream b -> a (reverse)" bench_pair "TCP 1 stream -R" tcp -R
	check "UDP ${BENCH_UDP_LEN}B packet rate" bench_pair "UDP ${BENCH_UDP_LEN}B -b 0" udp
	check "UDP ${BENCH_UDP_LEN}B packet rate, 4 streams" bench_pair "UDP ${BENCH_UDP_LEN}B -b 0 -P 4" udp -P 4
	check "latency ping -i 0.01 -c 500" bench_pair "ping min/avg/max" ping

	echo
	echo "  bench results (tun mtu $BENCH_MTU, routines ${BENCH_ROUTINES:-default}, offloads ${BENCH_OFFLOADS:-default}, ${BENCH_TIME}s per run; raw = veth, no clawbula)"
	python3 "$BF" table "$TABLE"
	echo
	[[ -n ${BENCH_OUT:-} ]] && python3 "$BF" table "$TABLE" >"$BENCH_OUT"
	return 0
}
