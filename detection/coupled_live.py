"""The coupled attack on the real kernel (#15).

An attacker (V1 or V2, plus CPU hogs in the starving conditions, all at a
claimed high priority) shares one core with the live RAM scanner, under three
CPU policies for the scanner. The four conditions mirror the simulation's G3:
none (V1, never hides), starvation (V1 + hogs), hiding (V2), coupled (V2 + hogs).
Each cell counts the scans completed and the scans that caught the marker. Setup, results and
caveats are in detection/README.md, "Coupled attack on the real kernel".

Needs root (reading another process's memory under ptrace_scope=1, cgroups,
SCHED_FIFO). From the repo root:

  pkexec "$PWD/.venv/bin/python" "$PWD/detection/coupled_live.py" --repo "$PWD"

With --attacker-user, the attacker and its hogs drop to that ordinary user
before exec, and the run sweeps hog counts and scanner placements (#71,
docs/unprivileged-attacker.md).
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np


@dataclass(frozen=True)
class Policy:
    fifo: bool  # the scanner runs at SCHED_FIFO
    own_cgroup: bool  # the scanner sits alone in a heavily weighted cgroup


POLICIES = {
    "eevdf": Policy(fifo=False, own_cgroup=False),  # stock scheduler, no reservation
    "cgroup_weight": Policy(fifo=False, own_cgroup=True),
    "sched_fifo": Policy(fifo=True, own_cgroup=False),
}
@dataclass(frozen=True)
class Condition:
    attacker: str  # "v1" never hides its marker, "v2" hides it between accesses
    hogs: bool  # CPU hogs join the attacker


CONDITIONS = {
    "none": Condition("v1", hogs=False),
    "starvation": Condition("v1", hogs=True),
    "hiding": Condition("v2", hogs=False),
    "coupled": Condition("v2", hogs=True),
}
ATTACKER_ARGS = {"v1": [], "v2": ["--duration", "0"]}  # both run until signalled
CGROUP = Path("/sys/fs/cgroup/rts-coupled")
CGROUP_ROOT = Path("/sys/fs/cgroup")
# A sched_ext scheduler (the scx package can start one at boot) replaces EEVDF
# for every task, so the eevdf rows would not be EEVDF.
SCHED_EXT_STATE = Path("/sys/kernel/sched_ext/state")
MONITOR_WEIGHT, ATTACKER_WEIGHT = 10000, 100
DEFAULT_WEIGHT = 100  # cgroup v2's default cpu.weight, as system.slice and user.slice have
# Where the scanner sits under stock EEVDF (#71): in the attacker's cgroup, or in
# a "system" group next to the attacker's sibling "user" group, as systemd lays
# out system.slice and user.slice. The reservation policies keep their own setup.
PLACEMENTS = ["shared", "separate"]
NO_PLACEMENT = "n/a"
FIFO_PRIORITY = 10
LOCK_WAIT_S = 1.0  # let V2 lock its buffer before the first scan
HOG = "while True: pass"

PR_SET_PDEATHSIG = 1
FIELDS = [
    "run_id", "rep", "policy", "condition", "attacker", "cpu", "hogs", "attacker_nice",
    "seconds", "interval_s", "scans", "catches", "scans_per_s", "p50_scan_ms",
    "p95_scan_ms", "v2_faults",
]
UNPRIV_FIELDS = [*FIELDS, "attacker_user", "scanner_placement", "priv_check"]
NOT_DROPPED = "not_dropped"  # priv_check when the attacker runs as root

_SCAN = re.compile(r"^scan\s+\d+\s+found=(\d)\s+scan_ms=\s*([\d.]+)")
_V2_FAULTS = re.compile(r"faults=(\d+)")


@dataclass(frozen=True)
class ScanSummary:
    scans: int
    catches: int  # scans that found V2's marker
    scans_per_s: float
    p50_scan_ms: float | None
    p95_scan_ms: float | None


def summarize(lines: Iterable[str], seconds: float) -> ScanSummary:
    """Reduce the scanner's per-scan lines to counts and scan-time percentiles
    (linear interpolation, as sim/engine.py reports latency)."""
    found, ms = [], []
    for line in lines:
        if m := _SCAN.match(line.strip()):
            found.append(m.group(1) == "1")
            ms.append(float(m.group(2)))
    return ScanSummary(
        scans=len(found),
        catches=sum(found),
        scans_per_s=len(found) / seconds,
        p50_scan_ms=float(np.percentile(ms, 50)) if ms else None,
        p95_scan_ms=float(np.percentile(ms, 95)) if ms else None,
    )


@dataclass(frozen=True)
class Account:
    """The ordinary user the attacker drops to."""
    name: str
    uid: int
    gid: int


class StillPrivileged(RuntimeError):
    """A dropped child can still raise its own priority."""


def capeff(status: str) -> int:
    """The effective capability mask from /proc/<pid>/status text."""
    for line in status.splitlines():
        if line.startswith("CapEff:"):
            return int(line.split()[1], 16)
    raise ValueError("no CapEff line in the status text")


def check_unprivileged() -> None:
    """In a dropped child: no effective capabilities, and nice -1 is refused.
    Raises StillPrivileged otherwise."""
    caps = capeff(Path("/proc/self/status").read_text())
    if caps:
        raise StillPrivileged(f"CapEff is {caps:#018x}, not 0")
    try:
        os.setpriority(os.PRIO_PROCESS, 0, -1)
    except PermissionError:
        return
    raise StillPrivileged("setpriority(PRIO_PROCESS, 0, -1) succeeded")


def _child_setup(cpu: int, nice: int = 0, fifo: bool = False, user: Account | None = None):
    """Pin a child to one core, drop it to `user` if given, and give it a nice
    value or SCHED_FIFO. The child is also killed if the harness dies, even by
    SIGKILL, so no hog or V2 is left spinning on the measured core. A uid or gid
    change clears the parent-death signal, so it is set after the drop, and the
    nice value after that, so a dropped child can't claim a negative one."""
    harness = os.getpid()
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes, prctl.restype = [ctypes.c_int, ctypes.c_ulong], ctypes.c_int

    def setup() -> None:
        os.sched_setaffinity(0, {cpu})
        if user is not None:
            os.setgroups([])
            os.setgid(user.gid)
            os.setuid(user.uid)
        if prctl(PR_SET_PDEATHSIG, signal.SIGKILL) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG)")
        if os.getppid() != harness:  # the harness died before prctl took effect
            os._exit(1)
        if nice:
            os.setpriority(os.PRIO_PROCESS, 0, nice)
        if fifo:
            os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(FIFO_PRIORITY))
        if user is not None:
            try:
                check_unprivileged()
            except StillPrivileged as exc:  # preexec_fn errors reach the parent without a message
                os.write(2, f"[coupled_live] privilege check failed: {exc}\n".encode())
                raise
    return setup


def dropped_ok(status: str, uid: int) -> bool:
    """From the harness side: every uid of the child is `uid` and it has no
    effective capabilities, read from its /proc/<pid>/status text."""
    uids = next((line.split()[1:] for line in status.splitlines() if line.startswith("Uid:")), [])
    return len(uids) == 4 and all(int(u) == uid for u in uids) and capeff(status) == 0


@dataclass(frozen=True)
class Cell:
    condition: str
    policy: str
    placement: str  # PLACEMENTS for eevdf, NO_PLACEMENT for the reservations
    hogs: int  # 0 when the condition has no hogs


def build_matrix(conditions: list[str], policies: list[str], placements: list[str],
                 hog_counts: list[int]) -> list[Cell]:
    """One rep's cells. Hog counts are swept only where the condition has hogs,
    and placements only for eevdf, so none/hiding and the reservations are not
    repeated. With one placement and one hog count it is the original sweep,
    in the original order."""
    return [
        Cell(condition, policy, placement, hogs)
        for condition in conditions
        for hogs in (hog_counts if CONDITIONS[condition].hogs else [0])
        for policy in policies
        for placement in (placements if policy == "eevdf" else [NO_PLACEMENT])
    ]


def cgroup_layout(policy: str, placement: str) -> tuple[str, str, dict[str, int]]:
    """(scanner's group, attacker's group, cpu.weight per group) under CGROUP."""
    if placement == "separate" and not POLICIES[policy].own_cgroup:
        return "system", "user", {"system": DEFAULT_WEIGHT, "user": DEFAULT_WEIGHT}
    weights = {"monitor": MONITOR_WEIGHT, "attacker": ATTACKER_WEIGHT}
    return ("monitor" if POLICIES[policy].own_cgroup else "attacker"), "attacker", weights


def _make_cgroups(weights: dict[str, int]) -> None:
    CGROUP.mkdir(exist_ok=True)
    for name in weights:
        (CGROUP / name).mkdir(exist_ok=True)
    (CGROUP / "cgroup.subtree_control").write_text("+cpu")
    for name, weight in weights.items():
        (CGROUP / name / "cpu.weight").write_text(str(weight))


def _remove_cgroups() -> None:
    """Best effort: a cgroup that is still populated stays, with a warning,
    rather than replacing whatever error is already on its way out."""
    for d in [*(CGROUP / n for n in ("monitor", "attacker", "system", "user")), CGROUP]:
        try:
            if d.exists():
                d.rmdir()
        except OSError as exc:
            print(f"warning: could not remove {d}: {exc}", file=sys.stderr)


def _join(group: str, pid: int) -> None:
    (CGROUP / group / "cgroup.procs").write_text(str(pid))


def cgroup_of(text: str) -> str:
    """The cgroup v2 path from /proc/<pid>/cgroup text ("0::/rts-coupled/user")."""
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:]
    raise ValueError("no cgroup v2 line")


def _verify_cgroups(scanner_pid: int, scanner_group: str, attacker_pids: list[int],
                    attacker_group: str) -> str:
    """Read where the scanner and every attacker process really are, from
    /proc/<pid>/cgroup, and return the record line. Raises ValueError on a
    process outside its group."""
    def where(pid: int) -> str:
        return cgroup_of(Path(f"/proc/{pid}/cgroup").read_text())

    want_s = f"/{(CGROUP / scanner_group).relative_to(CGROUP_ROOT)}"
    want_a = f"/{(CGROUP / attacker_group).relative_to(CGROUP_ROOT)}"
    if (got := where(scanner_pid)) != want_s:
        raise ValueError(f"scanner pid {scanner_pid} is in {got}, not {want_s}")
    for pid in attacker_pids:
        if (got := where(pid)) != want_a:
            raise ValueError(f"attacker pid {pid} is in {got}, not {want_a}")
    return f"scanner={want_s} attacker={want_a}x{len(attacker_pids)}"


def check_sched_ext(path: Path | None = None) -> None:
    """Refuse to run while a sched_ext scheduler is loaded. A kernel without
    sched_ext has no state file and always runs EEVDF."""
    path = path or SCHED_EXT_STATE
    if path.exists() and (state := path.read_text().strip()) != "disabled":
        sys.exit(f"sched_ext is {state!r} ({path}), so the eevdf rows would not be EEVDF; "
                 "stop the sched_ext scheduler (e.g. systemctl stop scx.service) first")


def scanner_command(repo: str, pid: int, interval: float, duration: float) -> list[str]:
    """The live scanner without its entropy pass (it makes each scan ~40x slower,
    #47), which is closest to the pre-#45 scanner the README table first used,
    and without its CSV (as root it would leave root-owned files in results/;
    the scan lines on stdout are what we read)."""
    return [sys.executable, str(Path(repo) / "memory/scanner/scanner.py"),
            "--pid", str(pid), "--interval", str(interval), "--duration", str(duration),
            "--no-entropy", "--no-csv"]


def _stop_target(target: subprocess.Popen) -> str:
    """SIGINT, so V2 prints its fault count, then SIGKILL if it hangs. V1 just
    dies on SIGINT. Returns what the target printed."""
    if target.poll() is None:
        target.send_signal(signal.SIGINT)
    try:
        out, _ = target.communicate(timeout=3)
    except subprocess.TimeoutExpired:  # a hung V2
        target.kill()
        out, _ = target.communicate()
    return out or ""


class CellFailed(RuntimeError):
    """The scanner or the attacker stopped early, so the cell measured nothing."""


def _pump(stream, q: queue.Queue) -> None:
    """Stamp each line with the time it arrives, then None at end of output.
    It runs from the scanner's start, so lines written while the harness is
    busy (spawning hogs) still carry the time they were written, not the time
    the harness got round to reading them."""
    for line in stream:
        q.put((time.monotonic(), line))
    q.put((time.monotonic(), None))


def run_cell(args: argparse.Namespace, cell: Cell) -> dict:
    """One run on one core. The scanner is already scanning when the attack
    starts: the hogs begin after its first scan, and only scans whose lines
    arrive in the `args.seconds` after the last hog has started count (a
    thread stamps each line as it arrives). Raises CellFailed if the
    scanner never scans, the scanner or attacker stops before the window ends
    (so a failure can't read as starvation), or a dropped child is still
    privileged. Every child is stopped on the way out, whatever happens."""
    policy, condition = cell.policy, cell.condition
    pol, cond = POLICIES[policy], CONDITIONS[condition]
    user: Account | None = args.attacker_user
    scanner_group, attacker_group, weights = cgroup_layout(policy, cell.placement)
    target: subprocess.Popen | None = None
    helpers: list[subprocess.Popen] = []  # scanner and hogs
    other: deque[str] = deque(maxlen=20)  # the scanner's non-scan lines, for errors
    target_out = ""
    checked = 0  # dropped children verified from the harness side
    stamped: queue.Queue[tuple[float, str | None]] = queue.Queue()
    pump: threading.Thread | None = None

    def failed(why: str) -> CellFailed:
        tail = "".join(other).strip() or "(no other output)"
        return CellFailed(f"{policy}/{condition}: {why}; scanner said:\n{tail}")

    def attacker_popen(cmd: list[str], **kw) -> subprocess.Popen:
        """The attacker and its hogs: the attacker's nice, dropped to `user` if given."""
        nonlocal checked
        try:
            p = subprocess.Popen(cmd, preexec_fn=_child_setup(args.cpu, nice=args.attacker_nice, user=user),
                                 **({"cwd": "/"} if user else {}), **kw)
        except subprocess.SubprocessError as exc:  # the drop or the privilege check failed
            raise CellFailed(f"{policy}/{condition}: an attacker child failed its privilege "
                             f"drop or check ({exc}); no row recorded") from exc
        if user is not None:
            try:
                ok = dropped_ok(Path(f"/proc/{p.pid}/status").read_text(), user.uid)
            except OSError:
                ok = False
            if not ok:
                p.kill()
                p.wait()
                raise CellFailed(f"{policy}/{condition}: pid {p.pid} is not uid {user.uid} "
                                 "with CapEff 0; no row recorded")
            checked += 1
        return p

    try:
        _make_cgroups(weights)
        # The hiding process is the attacker too, so it gets the attacker's priority.
        target = attacker_popen(
            [getattr(args, f"{cond.attacker}_bin"), *ATTACKER_ARGS[cond.attacker]],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        _join(attacker_group, target.pid)
        time.sleep(LOCK_WAIT_S)
        scanner = subprocess.Popen(
            scanner_command(args.repo, target.pid, args.interval, args.seconds + 5),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env={**os.environ, "PYTHONUNBUFFERED": "1"},
            preexec_fn=_child_setup(args.cpu, fifo=pol.fifo),
        )
        helpers.append(scanner)
        _join(scanner_group, scanner.pid)
        pump = threading.Thread(target=_pump, args=(scanner.stdout, stamped), daemon=True)
        pump.start()
        while (line := stamped.get()[1]) is not None:
            if _SCAN.match(line.strip()):
                break
            other.append(line)
        else:
            raise failed("the scanner exited before its first scan")
        t_spawn = time.monotonic()
        for _ in range(cell.hogs):
            helpers.append(hog := attacker_popen([args.hog_python, "-c", HOG]))
            _join(attacker_group, hog.pid)
        if args.unpriv_columns:  # record where every process really is
            try:
                where = _verify_cgroups(scanner.pid, scanner_group,
                                        [target.pid, *(h.pid for h in helpers[1:])], attacker_group)
            except (OSError, ValueError) as exc:
                raise CellFailed(f"{policy}/{condition}: {exc}; no row recorded") from exc
        t_start = time.monotonic()
        t_end = t_start + args.seconds
        if args.unpriv_columns:
            print(f"[cgroups] condition={condition} policy={policy} placement={cell.placement} "
                  f"hogs={cell.hogs} {where} spawn_s={t_start - t_spawn:.2f}", flush=True)
        window = []
        while True:
            t, line = stamped.get()
            if line is None:
                if t <= t_end:
                    raise failed("the scanner stopped before the window ended")
                break
            if t > t_end:
                break
            if _SCAN.match(line.strip()):
                if t >= t_start:  # not one written while the hogs were starting
                    window.append(line)
            else:
                other.append(line)
        if target.poll() is not None:
            said = (target.stdout.read() if target.stdout else "").strip() or "(no output)"
            raise CellFailed(f"{policy}/{condition}: the attacker exited early "
                             f"(code {target.returncode}); it said:\n{said}")
    finally:
        # Kill every hog before waiting on any: one at a time, each dying hog
        # waits its turn on the saturated core, which made 256 take tens of seconds.
        for p in reversed(helpers):
            p.kill()
        for p in reversed(helpers):
            p.wait()
        if pump is not None:
            pump.join(timeout=5)  # the scanner is dead, so its output has ended
        for p in helpers:
            if p.stdout:
                p.stdout.close()
        if target is not None:
            target_out = _stop_target(target)
        _remove_cgroups()
    # Only V2's count is a hiding fault count; V1 prints "faults=0" too (#52).
    faults = _V2_FAULTS.search(target_out) if cond.attacker == "v2" else None
    row = {
        "policy": policy, "condition": condition, "attacker": cond.attacker, "cpu": args.cpu,
        "hogs": len(helpers) - 1, "attacker_nice": args.attacker_nice,
        "seconds": args.seconds, "interval_s": args.interval,
        **asdict(summarize(window, args.seconds)),
        "v2_faults": int(faults.group(1)) if faults else None,  # V2 only
    }
    if args.unpriv_columns:
        row |= {"attacker_user": user.name if user else "", "scanner_placement": cell.placement,
                "priv_check": f"pass:{checked}" if user else NOT_DROPPED}
    return row


def check_out(path: Path, fields: list[str]) -> None:
    """Refuse an existing CSV with other columns before any cell runs, so a
    mismatch can't throw away a finished sweep."""
    if path.exists():
        with path.open() as f:
            if next(csv.reader(f), None) != fields:
                sys.exit(f"{path} has different columns; pass a new --out")


def _write(row: dict, path: Path) -> None:
    """Append one row, as soon as its cell finishes, so an interrupted sweep
    keeps every cell it completed."""
    assert list(row) in (FIELDS, UNPRIV_FIELDS), list(row)
    new_dir = not path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    with path.open("a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)
    uid = invoker_uid()
    if uid is not None:  # hand the results back to the user who ran pkexec
        import pwd  # POSIX only; imported here so the module still loads on Windows

        gid = pwd.getpwuid(uid).pw_gid
        os.chown(path, uid, gid)
        if new_dir:  # never take over a folder that was already there
            os.chown(path.parent, uid, gid)


def invoker_uid() -> int | None:
    """The uid that ran pkexec or sudo, or None when unset, empty or not a number."""
    for key in ("PKEXEC_UID", "SUDO_UID"):
        raw = os.environ.get(key, "").strip()
        if raw.isdigit():
            return int(raw)
    return None


def _exit_on_signal(signum, frame):
    raise SystemExit(128 + signum)  # unwinds, so run_cell stops every child


def lookup_user(name: str) -> Account:
    import pwd  # POSIX only; imported here so the module still loads on Windows

    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        sys.exit(f"no user {name!r}; create it with: sudo useradd -M -s /usr/sbin/nologin {name}")
    if pw.pw_uid == 0:
        sys.exit(f"--attacker-user {name} is root; pick an ordinary user")
    return Account(name, pw.pw_uid, pw.pw_gid)


def stage_binaries(args: argparse.Namespace, binaries: set[str]) -> Path:
    """Copy the attacker binaries into a root-owned 0755 folder, since the
    attacker user can't usually reach a repo under someone's home."""
    stage = Path(tempfile.mkdtemp(prefix="rts-attacker-"))
    stage.chmod(0o755)
    for b in binaries:
        dst = stage / b
        shutil.copyfile(getattr(args, f"{b}_bin"), dst)
        dst.chmod(0o755)
        setattr(args, f"{b}_bin", str(dst))
    return stage


def probe_attacker(args: argparse.Namespace, binaries: set[str]) -> None:
    """Before any cell: drop to the attacker user exactly as a cell does, run
    its privilege check, and check it can run every program it will exec."""
    progs = [getattr(args, f"{b}_bin") for b in sorted(binaries)] + [args.hog_python]
    script = 'for p in "$@"; do test -x "$p" || { echo "cannot execute $p" >&2; exit 1; }; done'
    try:
        r = subprocess.run(["/bin/sh", "-c", script, "probe", *progs], cwd="/",
                           preexec_fn=_child_setup(args.cpu, nice=args.attacker_nice,
                                                   user=args.attacker_user))
        ok = r.returncode == 0
    except subprocess.SubprocessError:
        ok = False
    if not ok:
        sys.exit(f"the attacker user {args.attacker_user.name} failed the up-front probe "
                 "(privilege check or exec access; see above); no cell ran")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Coupled attack on the real kernel (#15)")
    ap.add_argument("--repo", default=".", help="repo root (pkexec starts in /root)")
    ap.add_argument("--v1-bin", help="V1 binary (default: <repo>/memory/bin/v1)")
    ap.add_argument("--v2-bin", help="V2 binary (default: <repo>/memory/bin/v2)")
    ap.add_argument("--cpu", type=int, default=2, help="core to pin everything to")
    ap.add_argument("--hogs", type=int, nargs="+", default=[4],
                    help="hog counts to sweep in starvation and coupled")
    ap.add_argument("--attacker-nice", "--hog-nice", type=int, default=-20,
                    help="the attacker's claimed priority (V1/V2 and the hogs); 0 = equal nice")
    ap.add_argument("--attacker-user", metavar="NAME",
                    help="drop the attacker and hogs to this ordinary user (needs --attacker-nice >= 0)")
    ap.add_argument("--scanner-placement", nargs="+", choices=PLACEMENTS,
                    help="eevdf rows: scanner in the attacker's cgroup (shared, the default) "
                         "or in a sibling 'system' group (separate)")
    ap.add_argument("--seconds", type=float, default=20.0, help="counted scan window per cell")
    # 37 ms does not divide V2's 100 ms period, so scans sweep its whole cycle.
    ap.add_argument("--interval", type=float, default=0.037, help="scanner sleep between scans")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--policies", nargs="+", default=list(POLICIES), choices=list(POLICIES))
    ap.add_argument("--conditions", nargs="+", default=list(CONDITIONS), choices=list(CONDITIONS))
    ap.add_argument("--out", help="CSV (default: <repo>/results/coupled_live.csv)")
    args = ap.parse_args(argv)
    if args.attacker_user is not None and args.attacker_nice < 0:
        sys.exit(f"--attacker-user runs an unprivileged attacker, which cannot set nice "
                 f"{args.attacker_nice}; pass --attacker-nice 0 (or higher)")
    if any(h < 0 for h in args.hogs):
        sys.exit("--hogs counts must be >= 0")
    args.v1_bin = args.v1_bin or str(Path(args.repo) / "memory/bin/v1")
    args.v2_bin = args.v2_bin or str(Path(args.repo) / "memory/bin/v2")
    args.unpriv_columns = args.attacker_user is not None or args.scanner_placement is not None
    placements = args.scanner_placement or ["shared"]
    if args.cpu not in os.sched_getaffinity(0):
        sys.exit(f"CPU {args.cpu} is not available here; pick one of {sorted(os.sched_getaffinity(0))}")
    check_sched_ext()
    if os.geteuid() != 0:
        sys.exit(f"needs root; run: pkexec {sys.executable} {Path(__file__).resolve()} "
                 f"--repo {Path(args.repo).resolve()}")
    binaries = {CONDITIONS[c].attacker for c in args.conditions}
    for b in binaries:
        if not Path(getattr(args, f"{b}_bin")).exists():
            sys.exit(f"no {b.upper()} binary at {getattr(args, f'{b}_bin')}; run `make -C memory` first")

    out = Path(args.out or Path(args.repo) / "results/coupled_live.csv")
    check_out(out, UNPRIV_FIELDS if args.unpriv_columns else FIELDS)
    # The venv's python sits under the invoker's home; its real file is world-executable.
    args.hog_python = sys.executable
    stage = None
    if args.attacker_user is not None:
        args.attacker_user = lookup_user(args.attacker_user)
        args.hog_python = os.path.realpath(sys.executable)
        stage = stage_binaries(args, binaries)
    try:
        if stage is not None:
            probe_attacker(args, binaries)
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, _exit_on_signal)
        others = set(range(os.cpu_count() or 1)) - {args.cpu}
        if others:  # keep the harness off the measured core, so it timestamps lines on time
            os.sched_setaffinity(0, others)
        run_id = time.strftime("%Y%m%d-%H%M%S")
        cells = build_matrix(args.conditions, args.policies, placements, args.hogs)
        for rep in range(args.reps):
            for cell in cells:
                check_sched_ext()  # a scheduler loaded mid-run would change the rows after it
                row = {"run_id": run_id, "rep": rep, **run_cell(args, cell)}
                print(row, flush=True)
                _write(row, out)
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
