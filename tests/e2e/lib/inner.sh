#!/usr/bin/env bash
# Runs one scenario. Invoked by run.sh inside
#   unshare -rnmpf --kill-child --mount-proc --propagation private
# so we are "root" in a private user/net/mount/pid namespace. When this
# script (PID 1 of the namespace) exits, every process it started dies with it.
set -u

E2E_DIR=${E2E_DIR:?}
RUN_DIR=${RUN_DIR:?}
SCENARIO=${1:?scenario}
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-180}

# shellcheck source=common.sh
source "$E2E_DIR/lib/common.sh"

mount -t tmpfs none /run || die "mount tmpfs on /run (not in a private mount namespace?)"
mkdir -p /run/netns

trap cleanup EXIT
trap 'fail "interrupted/timeout after ${SCENARIO_TIMEOUT}s"; exit 124' TERM INT
# Watchdog: TERM ourselves so cleanup still dumps logs.
(sleep "$SCENARIO_TIMEOUT" && kill -TERM $$) >/dev/null 2>&1 &
BG_PIDS+=("$!")

f="$E2E_DIR/scenarios/$SCENARIO.sh"
[[ -f $f ]] || die "unknown scenario '$SCENARIO' ($f missing)"
ROLES=()
# shellcheck source=/dev/null
source "$f"

roles_desc=""
for r in "${ROLES[@]}"; do roles_desc+="$r=$(bin_label "$r") "; done
info "scenario $SCENARIO: ${roles_desc% }"
info "run dir: $RUN_DIR"

scenario_main
