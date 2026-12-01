#!/usr/bin/env bash
# The unprivileged-attacker run for #71 (docs/unprivileged-attacker.md), end to
# end, from one password prompt. From the repo root, as your own user:
#
#   pkexec "$PWD/scripts/run_unpriv.sh"
#
# Once root, it hands itself to a transient systemd unit, so the ~1.5 h run
# survives the terminal closing; follow it in results/unpriv_run.log. In order:
# create the rts-attacker user if missing, stop scx.service if active (a
# sched_ext scheduler would replace EEVDF), a smoke run, the automatic checks
# in detection/check_unpriv.py (any failure stops here, before the real run),
# then the real run and the same checks on it. Earlier outputs are moved aside,
# never overwritten, and an earlier run that is still going is stopped first.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SELF="$REPO/scripts/run_unpriv.sh"
[ "$(id -u)" = 0 ] || { echo "run as root: pkexec $SELF"; exit 1; }
INVOKER="${PKEXEC_UID:-${SUDO_UID:-}}"
[ -n "$INVOKER" ] || { echo "start it with pkexec or sudo, so results go back to your user"; exit 1; }

if [ -z "${RTS_DETACHED:-}" ]; then
  # An earlier run still going would share the core: stop it first. Its harness
  # cleans up on SIGTERM, and every attacker child dies with it (PDEATHSIG).
  for u in $(systemctl list-units --plain --no-legend 'rts-unpriv-*' | awk '{print $1}'); do
    echo "stopping earlier run $u"
    systemctl stop "$u"
  done
  for _ in $(seq 30); do
    if ! pgrep -u rts-attacker >/dev/null; then break; fi
    sleep 1
  done
  if pgrep -u rts-attacker >/dev/null; then
    echo "attacker processes from an earlier run are still alive; not starting"
    exit 1
  fi
  unit="rts-unpriv-$(date +%Y%m%d-%H%M%S)"
  systemd-run --unit="$unit" --collect --quiet -E RTS_DETACHED=1 -E PKEXEC_UID="$INVOKER" \
    /bin/bash "$SELF"
  echo "started $unit; follow $REPO/results/unpriv_run.log"
  exit 0
fi

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PYTHONDONTWRITEBYTECODE=1  # no root-owned __pycache__ in the checkout
cd "$REPO"
PY="$REPO/.venv/bin/python"
RES="$REPO/results"
USER_NAME=rts-attacker
STATE=/sys/kernel/sched_ext/state
SMOKE_CSV="$RES/unpriv_smoke.csv" SMOKE_LOG="$RES/unpriv_smoke.log"
FULL_CSV="$RES/coupled_live_unpriv.csv" FULL_LOG="$RES/unpriv_full.log"
LOG="$RES/unpriv_run.log"
STAMP="$(date +%Y%m%d-%H%M%S)"

if [ ! -d "$RES" ]; then
  mkdir -p "$RES"
  chown "$INVOKER:$(id -g "$INVOKER")" "$RES"
fi
for f in "$SMOKE_CSV" "$SMOKE_LOG" "$FULL_CSV" "$FULL_LOG" "$LOG"; do
  if [ -e "$f" ]; then mv "$f" "$f.prev-$STAMP"; fi
done
exec >>"$LOG" 2>&1

log() { echo "[$(date '+%F %T')] run_unpriv: $*"; }
sched_ext() { if [ -e "$STATE" ]; then cat "$STATE"; else echo "absent (no sched_ext)"; fi; }
finish() {
  local code=$?
  log "sched_ext state at end: $(sched_ext)"
  log "exit $code"
  for f in "$LOG" "$SMOKE_LOG" "$FULL_LOG"; do
    if [ -e "$f" ]; then chown "$INVOKER:$(id -g "$INVOKER")" "$f"; fi
  done
}
trap finish EXIT

log "start: commit $(git -c safe.directory="$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown), kernel $(uname -r)"
log "sched_ext state at start: $(sched_ext)"

if ! id -u "$USER_NAME" >/dev/null 2>&1; then
  useradd -M -s /usr/sbin/nologin "$USER_NAME"
  log "created $USER_NAME"
fi
log "attacker: $(id "$USER_NAME")"

for svc in scx.service scx_loader.service; do
  if systemctl is-active --quiet "$svc"; then
    systemctl stop "$svc"
    log "stopped $svc (not restarted afterwards)"
  fi
done
ext_running() { [ -e "$STATE" ] && [ "$(cat "$STATE")" != disabled ]; }
for _ in $(seq 50); do  # a stopping scheduler passes through "disabling"
  if ! ext_running; then break; fi
  sleep 0.1
done
if ext_running; then
  log "sched_ext is still $(cat "$STATE"); not running"
  exit 1
fi
log "sched_ext state before the runs: $(sched_ext)"

harness() {  # harness <csv> <run log> <args...>
  local out="$1" runlog="$2"; shift 2
  "$PY" "$REPO/detection/coupled_live.py" --repo "$REPO" --attacker-user "$USER_NAME" \
    --attacker-nice 0 --scanner-placement shared separate --out "$out" "$@" 2>&1 | tee "$runlog"
}
check() {  # check <csv> <run log> <args...>
  local out="$1" runlog="$2"; shift 2
  "$PY" -m detection.check_unpriv "$out" "$runlog" --baseline "$REPO/captured/coupled_live.csv" "$@"
}

log "smoke run: 1 rep, 3 s, hogs 1 256"
harness "$SMOKE_CSV" "$SMOKE_LOG" --hogs 1 256 --reps 1 --seconds 3
if ! check "$SMOKE_CSV" "$SMOKE_LOG" --hogs 1 256 --reps 1 --seconds 3; then
  log "smoke checks FAILED; the real run was not started"
  exit 1
fi
log "smoke checks passed"

log "real run: 5 reps, 20 s, hogs 1 4 16 64 256"
harness "$FULL_CSV" "$FULL_LOG" --hogs 1 4 16 64 256 --reps 5 --seconds 20
log "sched_ext state after the real run: $(sched_ext)"
if check "$FULL_CSV" "$FULL_LOG" --hogs 1 4 16 64 256 --reps 5 --seconds 20 --outliers; then
  log "real-run checks passed"
else
  log "real-run checks FAILED"
  exit 1
fi
log "done"
