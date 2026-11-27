# shellcheck shell=bash
# rekey: the real session lifetimes (REKEY_AFTER_TIME 120 s with +-15%
# jitter, REJECT_AFTER_TIME 180 s; they are protocol constants). a pings b
# and b pings a (20/s each) until the leader has rekeyed their tunnel twice, while one
# TCP connection a -> b carries a transfer paced over the first rekey. The
# leader's decision (the greater key) made the direct session, so only the
# leader rekeys it, about every 120 s; no ping may be
# lost, the transfer must be intact (sha256), no session in use may expire,
# and the other side answers every rekey (counted in its log: with the TCP
# transfer running, handshakes cannot be told from data by size). Takes
# about 4-5 minutes.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)
# Counts handshakes or rekeys, which log at debug.
LOG_LEVEL=debug

# The jittered rekey interval (102..138 s), with slack for the polling and
# for SECONDS' 1 s resolution.
GAP_MIN=100
GAP_MAX=142

# answered NODE PEER_OVERLAY_IP: handshakes NODE answered for the peer
# (debug lines of its log).
answered() { grep ' handshake answered ' "${NODE_LOG[$1]}" | grep -cF "($2)" || true; }

# rekeys NODE PEER_OVERLAY_IP: "rekeying" (debug) lines for that peer.
rekeys() { grep ' rekeying ' "${NODE_LOG[$1]}" | grep -cF "($2)" || true; }

# rekeyed_at_least NODE PEER N
rekeyed_at_least() { (($(rekeys "$1" "$2") >= $3)); }

# lost_of LOGFILE: echo requests without a reply, among those up to the
# last one answered. The pings are stopped with SIGINT, so the very last
# request may still have been in flight; it is not counted.
lost_of() {
	awk 'match($0, /icmp_seq=[0-9]+/) {
		s = substr($0, RSTART + 9, RLENGTH - 9) + 0; seen[s] = 1; if (s > max) max = s
	}
	END {
		if (max == 0) { print "none"; exit }
		n = 0; for (i = 1; i <= max; i++) if (!(i in seen)) n++; print n " of " max
	}' "$1"
}

# in_range V LO HI
in_range() { (($1 >= $2 && $1 <= $3)); }

scenario_main() {
	lan_topology lighthouse a b
	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	lighthouse_node
	std_node a port=0
	std_node b port=0

	local n
	for n in lighthouse a b; do node_start "$n"; done
	local A=$OVL_NET.2 B=$OVL_NET.3
	must "a -> b tunnel up" wait_ping a "$B" 15
	# The tunnel starts through the lighthouse; the decision that takes it
	# direct (a handshake) follows within a second. The session's age
	# counts from there.
	sleep 3
	local t_up=$((SECONDS - 2))
	check "b -> a works" ping_n b "$A" 5

	serve b tcp 5001
	# The leader (L, its peer's address LP) decided the direct path; the
	# follower (F) only answers.
	local L=a LP=$B F=b FP=$A
	if grep ' rekeying ' "${NODE_LOG[b]}" | grep -F "($A)" | grep -q 'path decision'; then
		L=b LP=$A F=a FP=$B
	fi
	info "the leader is $L"
	local h0 r0 rf0
	h0=$(answered "$F" "$FP")
	r0=$(rekeys "$L" "$LP")
	rf0=$(rekeys "$F" "$FP")
	local plog_a="$RUN_DIR/ping-a-b.txt" plog_b="$RUN_DIR/ping-b-a.txt" xlog="$RUN_DIR/xfer.txt"
	# At most 300 s; stopped once the second rekey is through.
	bg a ping -n -i 0.05 -c 6000 -W 1 "$B" >"$plog_a" 2>&1
	bg b ping -n -i 0.05 -c 6000 -W 1 "$A" >"$plog_b" 2>&1
	# 128 MiB paced over 150 s on one connection, across the first rekey.
	bg a python3 "$NETTOOL" xfer "$B" 5001 134217728 200 150 >"$xlog" 2>&1
	local px=$BG_LAST

	local t1=-1 t2=-1
	if wait_until $((GAP_MAX + 10)) rekeyed_at_least "$L" "$LP" $((r0 + 1)); then
		t1=$SECONDS
		info "first rekey $((t1 - t_up))s after the tunnel came up"
		if wait_until $((GAP_MAX + 10)) rekeyed_at_least "$L" "$LP" $((r0 + 2)); then
			t2=$SECONDS
			info "second rekey $((t2 - t1))s after the first"
		fi
	fi
	# Keep the traffic going across the second switch-over, then stop it.
	sleep 5
	pkill -INT -f "ping -n -i 0.05 -c 6000 -W 1 $OVL_NET\\." 2>/dev/null
	wait "$px" 2>/dev/null
	wait_until 10 not pgrep -f "ping -n -i 0.05 -c 6000" >/dev/null

	info "ping a -> b: $(grep -E 'packets transmitted' "$plog_a")"
	info "ping b -> a: $(grep -E 'packets transmitted' "$plog_b")"
	info "tcp transfer a -> b: $(cat "$xlog")"
	local la lb
	la=$(lost_of "$plog_a")
	lb=$(lost_of "$plog_b")
	check "no pings lost a -> b (lost $la)" test "${la%% *}" = 0
	check "no pings lost b -> a (lost $lb)" test "${lb%% *}" = 0
	check "TCP transfer across the first rekey, sha256 verified" grep -q '^ok' "$xlog"

	check "first rekey at 120s +- jitter (after $((t1 - t_up))s)" \
		in_range $((t1 < 0 ? -1 : t1 - t_up)) "$GAP_MIN" "$GAP_MAX"
	check "second rekey 120s +- jitter later (after $((t2 - t1))s)" \
		in_range $((t2 < 0 ? -1 : t2 - t1)) "$GAP_MIN" "$GAP_MAX"
	local rl rf h1
	rl=$(($(rekeys "$L" "$LP") - r0))
	rf=$(($(rekeys "$F" "$FP") - rf0))
	h1=$(answered "$F" "$FP")
	info "rekeys of the a-b tunnel: by $L $rl, by $F $rf; handshakes $F answered: $h0 -> $h1"
	check "$L (the leader) rekeyed the tunnel twice" test "$rl" -eq 2
	check "$F (the follower) never rekeyed it" test "$rf" -eq 0
	check "$F answered each rekey" test $((h1 - h0)) -ge "$rl"
	# Replaced sessions may run into REJECT_AFTER_TIME before the connection
	# manager drops them; the one in use never may.
	check "no session in use expired" not grep -qE 'session expired.*primary=true' "${NODE_LOG[a]}" "${NODE_LOG[b]}"
	check "a -> b still works" ping_n a "$B" 5
	check "b -> a still works" ping_n b "$A" 5
}
