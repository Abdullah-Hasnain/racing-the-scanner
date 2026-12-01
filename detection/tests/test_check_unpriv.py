"""The gate scripts/run_unpriv.sh runs between the smoke run and the real one (#71)."""

import pandas as pd
import pytest

from detection import check_unpriv as cu
from detection.coupled_live import UNPRIV_FIELDS, cgroup_layout

HOGS, REPS = [1, 256], 2


def _run():
    """A clean run: one row per expected cell, and the [cgroups] lines that go with it."""
    rows, log = [], []
    for rep, cond, pol, place, hogs in sorted(cu.expected(HOGS, REPS)):
        v2 = cond in ("hiding", "coupled")
        row = dict.fromkeys(UNPRIV_FIELDS, 0) | dict(
            run_id="r1", rep=rep, policy=pol, condition=cond, attacker="v2" if v2 else "v1", hogs=hogs,
            seconds=3.0, interval_s=0.037, scans=80, catches=8, scans_per_s=26.7, p95_scan_ms=0.2,
            v2_faults=30 if v2 else None, attacker_user="rts-attacker", scanner_placement=place,
            priv_check=f"pass:{hogs + 1}")
        rows.append(row)
        s, a, _ = cgroup_layout(pol, place)
        log.append(f"[cgroups] condition={cond} policy={pol} placement={place} hogs={hogs} "
                   f"scanner=/rts-coupled/{s} attacker=/rts-coupled/{a}x{hogs + 1} spawn_s=0.01")
    return pd.DataFrame(rows, columns=UNPRIV_FIELDS), "\n".join(log)


def _problems(df, log):
    return cu.check_rows(df, HOGS, REPS, 3.0, 26.75) + cu.check_cgroups(log, HOGS, REPS)


def test_a_clean_run_passes():
    assert _problems(*_run()) == []


def test_the_csv_round_trip_keeps_the_reservations_placement(tmp_path):
    df, log = _run()
    df.to_csv(tmp_path / "u.csv", index=False)
    assert _problems(cu.read(tmp_path / "u.csv"), log) == []


@pytest.mark.parametrize("break_it, says", [
    (lambda df: df.drop(df[df["hogs"] == 256].index[0]), "no row"),
    (lambda df: df.assign(priv_check=df["priv_check"].where(df.index != 3, "not_dropped")), "priv_check"),
    (lambda df: df.assign(scans_per_s=df["scans_per_s"].where(df.index != 5, 0.0)), "scans_per_s <= 0"),
    (lambda df: df.assign(scans_per_s=df["scans_per_s"].where(df["condition"] != "none", 15.0)),
     "from the root"),
    (lambda df: pd.concat([df, df.iloc[[0]]]), "duplicate"),
    # The smoke run of 2026-12-01: 164 scans in a 3 s window at a 37 ms interval.
    (lambda df: df.assign(scans=df["scans"].where(df.index != 7, 164)), "more scans than the window"),
])
def test_each_gate_fails_a_broken_run(break_it, says):
    df, log = _run()
    assert any(says in p for p in _problems(break_it(df), log))


def test_a_process_in_the_wrong_cgroup_or_a_missing_record_fails():
    df, log = _run()
    wrong = log.replace("scanner=/rts-coupled/system", "scanner=/rts-coupled/user", 1)
    assert any("scanner in /rts-coupled/user" in p for p in _problems(df, wrong))
    short = "\n".join(log.splitlines()[1:])
    assert any("[cgroups] records" in p for p in _problems(df, short))


def test_outliers_flag_only_a_rep_far_from_its_cell():
    df = pd.DataFrame(dict(rep=range(5), condition="coupled", policy="eevdf", scanner_placement="shared",
                           hogs=4, scans_per_s=[20.0, 20.5, 19.8, 20.1, 9.0], catches=[30] * 5,
                           p95_scan_ms=[0.2] * 5))
    found = cu.outliers(df)
    assert len(found) == 1 and "rep 4" in found[0] and "scans_per_s" in found[0]
