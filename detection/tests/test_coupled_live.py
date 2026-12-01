"""The live coupled run reduces scanner output to scans, catches and latency (#15)."""

import pytest

from detection.coupled_live import summarize

SCANNER_OUT = """\
[scanner] yara not available; using plain byte search
scan    1  found=0  scan_ms=   2.00
scan    2  found=1  scan_ms=   4.00
scan    3  found=0  scan_ms=  10.00
scan    4  found=0  scan_ms=   4.00

catch rate: 1/4 = 25.00%
"""


def test_summarize_counts_scans_and_catches():
    s = summarize(SCANNER_OUT.splitlines(), seconds=2.0)
    assert (s.scans, s.catches) == (4, 1)
    assert s.scans_per_s == pytest.approx(2.0)


def test_summarize_reports_median_and_p95_scan_time():
    # Linear-interpolated percentiles, as the simulation reports them:
    # sorted [2, 4, 4, 10], p95 sits 0.85 of the way from 4 to 10.
    s = summarize(SCANNER_OUT.splitlines(), seconds=2.0)
    assert s.p50_scan_ms == pytest.approx(4.0)
    assert s.p95_scan_ms == pytest.approx(9.1)


def test_summarize_with_no_scans_has_no_latency():
    s = summarize(["[scanner] target process gone"], seconds=1.0)
    assert (s.scans, s.catches, s.scans_per_s) == (0, 0, 0.0)
    assert s.p50_scan_ms is None and s.p95_scan_ms is None


def test_scanner_skips_entropy_and_csv():
    # The entropy pass makes each scan ~40x slower (#47), so a scanner run with it
    # would be starved differently from the captured G3 run. As root, the CSV
    # would also leave root-owned files in results/.
    from detection.coupled_live import scanner_command

    cmd = scanner_command("/repo", pid=42, interval=0.037, duration=25)
    assert Path(cmd[1]) == Path("/repo/memory/scanner/scanner.py")  # "\\" on Windows
    assert {"--no-entropy", "--no-csv"} <= set(cmd)
    assert cmd[cmd.index("--pid") + 1] == "42"


# The current scanner's line (#45/#49); the fixture above is the pre-#45 one.
CURRENT_LINE = "scan    3  found=1  scan_ms=   0.30  max_entropy= 0.00  entropy_flag=0"


def test_summarize_reads_the_current_scanner_line():
    s = summarize([CURRENT_LINE], seconds=1.0)
    assert (s.scans, s.catches, s.p50_scan_ms) == (1, 1, 0.30)


# --- run_cell without root: stand-in scanner and V2, no pinning, no cgroups ---

import argparse  # noqa: E402
import os  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from detection import coupled_live  # noqa: E402

FAKE_V2 = """\
import os, signal, sys, time
def done(*_):
    print("[v2] done: accesses=7 faults=7 relocks=7", flush=True); sys.exit(0)
signal.signal(signal.SIGINT, done)
open(os.environ["RTS_STANDIN_READY"], "w").close()  # SIGINT is handled from here on
print("[v2] pid ready", flush=True)
while True: time.sleep(0.05)
"""

# The stand-in scanner starts scanning only once the attacker stand-in has said
# it's ready, as LOCK_WAIT_S does for the real V2. With LOCK_WAIT_S at 0, timing
# alone flaked on a loaded host: V2 not yet handling SIGINT, or not yet exited.
WAIT_FOR_ATTACKER = (
    "import os as _os, time as _time\n"
    "for _ in range(2000):  # up to 10 s\n"
    "    if _os.path.exists(_os.environ['RTS_STANDIN_READY']): break\n"
    "    _time.sleep(0.005)\n"
)


def _script(tmp_path: Path, name: str, body: str) -> Path:
    """An executable stand-in. The Python body goes in its own file and a
    #!/bin/sh wrapper execs it, since a #! line holding sys.executable breaks
    when the interpreter path has a space (a checkout under "Fall 2026")."""
    py = tmp_path / f"{name}.py"
    py.write_text(body)
    p = tmp_path / name
    p.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py}" "$@"\n')
    p.chmod(0o755)
    return p


def _gone(pid: int, timeout: float = 3.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        # A zombie still answers kill(0), so read its state from /proc (Linux only).
        # The process can exit between kill(0) and the read; that read then raises.
        try:
            if Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z":
                return True
        except ProcessLookupError:
            return True
        except FileNotFoundError:
            if Path("/proc").is_dir():  # exited and was reaped; no /proc at all on macOS
                return True
        time.sleep(0.05)
    return False


@pytest.fixture
def cell(tmp_path, monkeypatch):
    """Run one cell with the given stand-in scanner body; record every child pid."""
    joined: list[int] = []
    monkeypatch.setattr(coupled_live, "_child_setup", lambda *a, **k: None)
    monkeypatch.setattr(coupled_live, "_make_cgroups", lambda weights: None)
    monkeypatch.setattr(coupled_live, "_join", lambda cg, pid: (joined.append(pid), time.sleep(run.join_delay)))
    monkeypatch.setattr(coupled_live, "_remove_cgroups", lambda: None)
    monkeypatch.setattr(coupled_live, "_verify_cgroups", lambda *a: "scanner=/s attacker=/ax1")
    monkeypatch.setattr(coupled_live, "LOCK_WAIT_S", 0)  # skip V2's lock wait
    monkeypatch.setenv("RTS_STANDIN_READY", str(tmp_path / "attacker.ready"))

    def run(scanner_body: str, condition: str = "coupled", seconds: float = 0.6,
            v2_body: str = FAKE_V2, unpriv_columns: bool = False) -> dict:
        scanner = tmp_path / "scanner.py"
        scanner.write_text(WAIT_FOR_ATTACKER + scanner_body)
        monkeypatch.setattr(coupled_live, "scanner_command",
                            lambda *a: [sys.executable, str(scanner)])
        args = argparse.Namespace(
            v1_bin=str(_script(tmp_path, "v1", FAKE_V2)), v2_bin=str(_script(tmp_path, "v2", v2_body)),
            cpu=0, attacker_nice=-20, seconds=seconds, interval=0.01, repo=".",
            attacker_user=None, unpriv_columns=unpriv_columns, hog_python=sys.executable,
        )
        hogs = 1 if coupled_live.CONDITIONS[condition].hogs else 0
        return coupled_live.run_cell(args, coupled_live.Cell(condition, "eevdf", "shared", hogs))

    run.joined = joined
    run.join_delay = 0.0
    return run


@pytest.mark.skipif(sys.platform == "win32", reason="stand-ins need /bin/sh and SIGINT")
def test_window_skips_the_first_scan_and_lines_after_it_ends(cell):
    # First scan misses, scans in the window catch, scans after the window miss.
    row = cell(
        "import time\n"
        "print('scan 1 found=0 scan_ms= 0.30', flush=True)\n"
        "for i in range(10): time.sleep(0.02); print(f'scan {i+2} found=1 scan_ms= 0.30', flush=True)\n"
        "time.sleep(1.0)\n"
        "for i in range(5): print(f'scan {i+20} found=0 scan_ms= 0.30', flush=True)\n"
    )
    assert row["scans"] == 10 and row["catches"] == 10
    assert row["v2_faults"] == 7
    assert all(_gone(p) for p in cell.joined)


@pytest.mark.skipif(sys.platform == "win32", reason="stand-ins need /bin/sh and SIGINT")
def test_scanner_that_crashes_before_scanning_raises_with_its_output(cell):
    with pytest.raises(RuntimeError, match="PermissionError: denied"):
        cell("import sys\nprint('PermissionError: denied', flush=True)\nsys.exit(1)\n")
    assert all(_gone(p) for p in cell.joined)


@pytest.mark.skipif(sys.platform == "win32", reason="stand-ins need /bin/sh and SIGINT")
def test_scanner_that_stops_mid_window_raises(cell):
    # A scanner that quits early would otherwise read as a starved one.
    with pytest.raises(RuntimeError, match="target process gone"):
        cell(
            "print('scan 1 found=0 scan_ms= 0.30', flush=True)\n"
            "for i in range(3): print(f'scan {i+2} found=1 scan_ms= 0.30', flush=True)\n"
            "print('[scanner] target process gone', flush=True)\n"
        )
    assert all(_gone(p) for p in cell.joined), "attacker or hogs outlived a failed cell"


@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux: /proc, affinity, prctl")
def test_children_die_with_the_harness(tmp_path):
    # SIGKILL skips every finally; PDEATHSIG still takes the children down.
    parent = subprocess.Popen(
        [sys.executable, "-c",
         "import subprocess, sys, time\n"
         "from detection.coupled_live import _child_setup\n"
         "c = subprocess.Popen(['sleep', '300'], preexec_fn=_child_setup(0))\n"
         "print(c.pid, flush=True); time.sleep(300)\n"],
        stdout=subprocess.PIPE, text=True,
    )
    child = int(parent.stdout.readline())
    parent.send_signal(signal.SIGKILL)
    parent.wait()
    assert _gone(child), "a child outlived the harness"


def test_out_file_with_other_columns_is_refused_before_any_cell(tmp_path):
    out = tmp_path / "coupled.csv"
    out.write_text("run_id,old_column\n1,2\n")
    with pytest.raises(SystemExit, match="different columns"):
        coupled_live.check_out(out, coupled_live.FIELDS)
    coupled_live.check_out(tmp_path / "new.csv", coupled_live.FIELDS)  # a new file is fine


def test_module_imports_without_posix_only_modules():
    # Windows has no pwd; make test must still collect this file there (scripts/setup.ps1).
    r = subprocess.run([sys.executable, "-c",
                        "import sys; sys.modules['pwd'] = None\nimport detection.coupled_live"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="stand-ins need /bin/sh and SIGINT")
def test_attacker_that_exits_early_raises_with_its_own_output(cell):
    # Scans for up to 5 s, well past the 0.6 s window, so the harness ends the window.
    scanning = "import time\nfor i in range(500): print(f'scan {i} found=0 scan_ms= 0.30', flush=True); time.sleep(0.01)\n"
    exits = ("import os\nprint('[v2] integrity mismatch at page 3', flush=True)\n"
             "open(os.environ['RTS_STANDIN_READY'], 'w').close()\n")  # then exits
    with pytest.raises(coupled_live.CellFailed, match="integrity mismatch"):
        cell(scanning, v2_body=exits)
    assert all(_gone(p) for p in cell.joined)


@pytest.mark.skipif(sys.platform == "win32", reason="stand-ins need /bin/sh and SIGINT")
def test_v1_rows_have_no_v2_fault_count(cell):
    # Since #52, V1 also prints "done: ... faults=0" on SIGINT; that is not a V2 count.
    row = cell(
        "import time\n"
        "for i in range(60): print(f'scan {i} found=1 scan_ms= 0.30', flush=True); time.sleep(0.02)\n",
        condition="none",
    )
    assert row["attacker"] == "v1" and row["v2_faults"] is None


def _row():
    return dict.fromkeys(coupled_live.FIELDS, 0)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX chown and pwd")
@pytest.mark.parametrize("raw", ["", "abc", " "])
def test_write_ignores_an_empty_or_bad_invoker_uid(tmp_path, monkeypatch, raw):
    monkeypatch.setenv("PKEXEC_UID", raw)
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.setattr(os, "chown", lambda *a: pytest.fail("chown without a valid uid"))
    coupled_live._write(_row(), tmp_path / "c.csv")
    assert (tmp_path / "c.csv").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX chown, getuid and pwd")
def test_write_chowns_the_results_dir_only_when_it_created_it(tmp_path, monkeypatch):
    monkeypatch.setenv("PKEXEC_UID", str(os.getuid()))
    owned: list[str] = []
    monkeypatch.setattr(os, "chown", lambda p, uid, gid: owned.append(Path(p).name))
    coupled_live._write(_row(), tmp_path / "new" / "c.csv")
    assert owned == ["c.csv", "new"]
    owned.clear()
    coupled_live._write(_row(), tmp_path / "c.csv")  # tmp_path existed already
    assert owned == ["c.csv"]


@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux sched_getaffinity")
def test_a_cpu_outside_the_affinity_mask_is_refused(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    bad = max(os.sched_getaffinity(0)) + 1
    with pytest.raises(SystemExit, match=f"CPU {bad}"):
        coupled_live.main(["--cpu", str(bad), "--v1-bin", sys.executable, "--v2-bin", sys.executable])


# --- the unprivileged attacker (#71) ---

# The columns of captured/coupled_live.csv, which the default mode must keep.
ORIGINAL_FIELDS = [
    "run_id", "rep", "policy", "condition", "attacker", "cpu", "hogs", "attacker_nice",
    "seconds", "interval_s", "scans", "catches", "scans_per_s", "p50_scan_ms",
    "p95_scan_ms", "v2_faults",
]


@pytest.mark.parametrize("nice", [[], ["--attacker-nice", "-1"], ["--attacker-nice", "-20"]])
def test_attacker_user_with_a_negative_nice_is_refused(nice):
    # The default nice is -20, so --attacker-user alone is refused too.
    with pytest.raises(SystemExit, match="--attacker-nice 0"):
        coupled_live.main(["--attacker-user", "rts-attacker", *nice])


STATUS = """\
Name:\tpython3
Uid:\t1001\t1001\t1001\t1001
Gid:\t1001\t1001\t1001\t1001
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t{capeff}
CapBnd:\t000001ffffffffff
"""


def test_capeff_parses_the_effective_mask():
    assert coupled_live.capeff(STATUS.format(capeff="0000000000000000")) == 0
    # Root's full set; bit 23 is CAP_SYS_NICE.
    assert coupled_live.capeff(STATUS.format(capeff="000001ffffffffff")) >> 23 & 1
    with pytest.raises(ValueError):
        coupled_live.capeff("Name:\tx\n")


def test_dropped_ok_needs_every_uid_and_no_capabilities():
    assert coupled_live.dropped_ok(STATUS.format(capeff="0000000000000000"), 1001)
    assert not coupled_live.dropped_ok(STATUS.format(capeff="0000000000800000"), 1001)
    assert not coupled_live.dropped_ok(STATUS.format(capeff="0000000000000000"), 1002)
    saved_root = STATUS.replace("1001\t1001\t1001\t1001", "1001\t1001\t0\t1001", 1)
    assert not coupled_live.dropped_ok(saved_root.format(capeff="0000000000000000"), 1001)


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs an ordinary Linux user")
def test_check_unprivileged_passes_for_an_ordinary_process():
    import resource

    if resource.getrlimit(resource.RLIMIT_NICE)[0] > 20:
        pytest.skip("RLIMIT_NICE lets this user go below nice 0")
    coupled_live.check_unprivileged()


def test_check_unprivileged_refuses_capabilities(monkeypatch):
    monkeypatch.setattr(coupled_live.Path, "read_text", lambda self: STATUS.format(capeff="0000000000800000"))
    with pytest.raises(coupled_live.StillPrivileged, match="CapEff"):
        coupled_live.check_unprivileged()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux prctl and affinity")
def test_child_setup_drops_before_pdeathsig_and_nice(monkeypatch):
    # A uid/gid change clears PR_SET_PDEATHSIG, and a negative nice must fail as
    # the attacker, so: pin, drop, then the death signal, then nice, then the check.
    calls: list[str] = []

    class FakeLib:
        def __init__(self, *a, **k):
            self.prctl = self

        def __call__(self, *a):
            calls.append("prctl")
            return 0

    monkeypatch.setattr(coupled_live.ctypes, "CDLL", FakeLib)
    for name in ("sched_setaffinity", "setgroups", "setgid", "setuid", "setpriority"):
        monkeypatch.setattr(os, name, lambda *a, n=name: calls.append(n))
    monkeypatch.setattr(os, "getppid", os.getpid)  # setup runs in this process
    monkeypatch.setattr(coupled_live, "check_unprivileged", lambda: calls.append("check"))
    user = coupled_live.Account("rts-attacker", 1001, 1001)
    coupled_live._child_setup(2, nice=5, user=user)()
    assert calls == ["sched_setaffinity", "setgroups", "setgid", "setuid", "prctl",
                     "setpriority", "check"]


def _old_matrix():
    """The sweep before #71: every condition, then every policy, one cell each."""
    return [(c, p) for c in coupled_live.CONDITIONS for p in coupled_live.POLICIES]


def test_default_matrix_is_the_original_sweep():
    cells = coupled_live.build_matrix(list(coupled_live.CONDITIONS), list(coupled_live.POLICIES),
                                      ["shared"], [4])
    assert [(c.condition, c.policy) for c in cells] == _old_matrix()
    assert {c.hogs for c in cells if coupled_live.CONDITIONS[c.condition].hogs} == {4}


def test_matrix_sweeps_hogs_only_with_hogs_and_placement_only_for_eevdf():
    hogs = [1, 4, 16, 64, 256]
    cells = coupled_live.build_matrix(list(coupled_live.CONDITIONS), list(coupled_live.POLICIES),
                                      ["shared", "separate"], hogs)
    # none/hiding: 4 cells each; starvation/coupled: 4 cells per hog count.
    assert len(cells) == 2 * 4 + 2 * 4 * len(hogs)
    assert len(set(cells)) == len(cells)
    for c in cells:
        assert (c.hogs in hogs) if coupled_live.CONDITIONS[c.condition].hogs else c.hogs == 0
        assert (c.placement in ("shared", "separate")) == (c.policy == "eevdf")
        assert (c.placement == "n/a") == (c.policy != "eevdf")


def test_separate_placement_puts_the_scanner_in_a_sibling_group_at_default_weight():
    assert coupled_live.cgroup_layout("eevdf", "separate") == ("system", "user", {"system": 100, "user": 100})
    assert coupled_live.cgroup_layout("eevdf", "shared")[:2] == ("attacker", "attacker")
    # The reservations keep their own setup.
    assert coupled_live.cgroup_layout("cgroup_weight", "n/a") == (
        "monitor", "attacker", {"monitor": 10000, "attacker": 100})
    assert coupled_live.cgroup_layout("sched_fifo", "n/a")[:2] == ("attacker", "attacker")


@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux sched_getaffinity")
def test_default_main_runs_the_original_sweep_and_columns(tmp_path, monkeypatch):
    seen = []

    def fake_cell(args, cell):
        seen.append((cell.condition, cell.policy, cell.hogs))
        assert args.hog_python == sys.executable and args.attacker_user is None
        return {k: 0 for k in ORIGINAL_FIELDS[2:]}

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "sched_setaffinity", lambda *a: None)
    monkeypatch.setattr(coupled_live, "check_sched_ext", lambda: None)
    monkeypatch.setattr(coupled_live.signal, "signal", lambda *a: None)
    monkeypatch.setattr(coupled_live, "run_cell", fake_cell)
    out = tmp_path / "c.csv"
    coupled_live.main(["--cpu", str(min(os.sched_getaffinity(0))), "--reps", "1", "--out", str(out),
                       "--v1-bin", sys.executable, "--v2-bin", sys.executable])
    assert coupled_live.FIELDS == ORIGINAL_FIELDS
    assert [(c, p) for c, p, _ in seen] == _old_matrix()
    assert {h for c, _, h in seen if c in ("starvation", "coupled")} == {4}
    assert out.read_text().splitlines()[0] == ",".join(ORIGINAL_FIELDS)


@pytest.mark.skipif(sys.platform == "win32", reason="stand-ins need /bin/sh and SIGINT")
def test_unpriv_columns_follow_the_original_ones(cell):
    row = cell("import time\n"
               "for i in range(60): print(f'scan {i} found=1 scan_ms= 0.30', flush=True); time.sleep(0.02)\n",
               condition="none", unpriv_columns=True)
    assert list(row) == coupled_live.UNPRIV_FIELDS[2:]
    assert coupled_live.UNPRIV_FIELDS[:16] == ORIGINAL_FIELDS
    assert (row["attacker_user"], row["scanner_placement"], row["priv_check"]) == ("", "shared", "not_dropped")


@pytest.mark.parametrize("state", ["enabled", "enabling", "disabling"])
def test_a_loaded_sched_ext_scheduler_is_refused(tmp_path, state):
    f = tmp_path / "state"
    f.write_text(state + "\n")
    with pytest.raises(SystemExit, match="not be EEVDF"):
        coupled_live.check_sched_ext(f)


def test_eevdf_or_no_sched_ext_is_accepted(tmp_path):
    f = tmp_path / "state"
    f.write_text("disabled\n")
    coupled_live.check_sched_ext(f)
    coupled_live.check_sched_ext(tmp_path / "absent")  # a kernel built without sched_ext


@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux sched_getaffinity")
def test_main_refuses_to_start_under_sched_ext(tmp_path, monkeypatch):
    f = tmp_path / "state"
    f.write_text("enabled\n")
    monkeypatch.setattr(coupled_live, "SCHED_EXT_STATE", f)
    with pytest.raises(SystemExit, match="not be EEVDF"):
        coupled_live.main(["--cpu", str(min(os.sched_getaffinity(0)))])


def test_cgroup_of_reads_the_v2_line():
    assert coupled_live.cgroup_of("0::/rts-coupled/system\n") == "/rts-coupled/system"
    assert coupled_live.cgroup_of("12:cpu:/old\n0::/rts-coupled/user\n") == "/rts-coupled/user"
    with pytest.raises(ValueError):
        coupled_live.cgroup_of("12:cpu:/old\n")


def test_verify_cgroups_names_a_process_outside_its_group(monkeypatch):
    where = {1: "/rts-coupled/system", 2: "/rts-coupled/user", 3: "/user.slice"}
    monkeypatch.setattr(coupled_live.Path, "read_text",
                        lambda self: f"0::{where[int(self.parts[2])]}\n")
    assert coupled_live._verify_cgroups(1, "system", [2], "user") == \
        "scanner=/rts-coupled/system attacker=/rts-coupled/userx1"
    with pytest.raises(ValueError, match="attacker pid 3 is in /user.slice"):
        coupled_live._verify_cgroups(1, "system", [2, 3], "user")
    with pytest.raises(ValueError, match="scanner pid 2"):
        coupled_live._verify_cgroups(2, "system", [2], "user")


@pytest.mark.skipif(sys.platform == "win32", reason="stand-ins need /bin/sh and SIGINT")
def test_scans_written_while_the_hogs_start_are_not_counted(cell):
    # 256 hogs on a saturated core took seconds to start (smoke run, 2026-12-01),
    # and the window counted the scans that piled up meanwhile: 164 scans in 3 s
    # at a 37 ms interval. Here a scan every 10 ms, a 0.5 s spawn, a 0.6 s window.
    cell.join_delay = 0.25  # the attacker's join, then the one hog's
    row = cell("import time\n"
               "for i in range(300): print(f'scan {i} found=1 scan_ms= 0.30', flush=True); time.sleep(0.01)\n")
    assert row["scans"] <= 0.6 / 0.01 + 5, row["scans"]
    assert all(_gone(p) for p in cell.joined)
