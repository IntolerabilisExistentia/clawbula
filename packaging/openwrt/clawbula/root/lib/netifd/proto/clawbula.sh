#!/bin/sh
# The netifd protocol "clawbula": an interface (proto 'clawbula') is a node,
# run by netifd as the interface's protocol task, with the interface's name
# as its tun device. The option `config` is the node's TOML config.

[ -x /usr/bin/clawbula ] || exit 0

[ -n "$INCLUDE_ONLY" ] || {
	. /lib/functions.sh
	. ../netifd-proto.sh
	init_proto "$@"
}

proto_clawbula_init_config() {
	proto_config_add_string config
	available=1
	no_device=1
}

# A TOML basic string.
toml_str() {
	printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

proto_clawbula_setup() {
	local config="$1"
	local dir="/var/etc/clawbula/$config"
	local sock="/run/clawbula/$config.sock"
	local text out status addr

	umask 077
	rm -rf "$dir"
	mkdir -p "$dir"
	config_load network
	config_get text "$config" config
	printf '%s\n' "$text" | tr -d '\r' > "$dir/10-config.toml"
	# Merged last, so that nothing overrides it: netifd owns the device,
	# the socket below finds the node, and syslog stamps the log lines.
	cat > "$dir/20-netifd.toml" <<-EOF
		[tun]
		disabled = false
		dev = $(toml_str "$config")
		[control]
		socket = $(toml_str "$sock")
		[logging]
		disable_timestamp = true
	EOF

	if ! out="$(/usr/bin/clawbula --test --config "$dir" 2>&1)"; then
		# The error is the last line: the config printed before it holds
		# the keys. Tagged, so that `logread -e clawbula` finds it.
		logger -t clawbula -p daemon.err "$config: ${out##*
}"
		proto_notify_error "$config" CLAWBULA_CONFIG
		proto_block_restart "$config"
		return
	fi

	proto_run_command "$config" /usr/bin/clawbula --config "$dir"

	# The node answers on its control socket once its device is up with
	# its addresses. It may first wait for DNS, so there is no time limit:
	# should it exit, netifd tears the interface down, which ends this.
	until status="$(/usr/bin/clawbula status --json --socket "$sock" 2>/dev/null)"; do
		sleep 1
	done

	# The addresses (the certificate's networks) are the node's: netifd
	# shows them but leaves them, and their routes, alone.
	proto_init_update "$config" 1 1
	for addr in $(jsonfilter -s "$status" -e '@.networks[*]'); do
		case "$addr" in
		*:*) proto_add_ipv6_address "${addr%/*}" "${addr#*/}" ;;
		*) proto_add_ipv4_address "${addr%/*}" "${addr#*/}" ;;
		esac
	done
	proto_send_update "$config"
}

proto_clawbula_teardown() {
	proto_kill_command "$1"
	rm -rf "/var/etc/clawbula/$1"
}

[ -n "$INCLUDE_ONLY" ] || {
	add_protocol clawbula
}
