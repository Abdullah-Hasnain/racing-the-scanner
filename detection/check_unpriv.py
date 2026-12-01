"""Check an unprivileged coupled_live run (#71) before trusting it.

Gates: every expected cell has exactly one row, every row passed the privilege
check, every scan rate is above 0 and within what the scan interval allows, the no-attack rows sit within 25% of the
root capture's, and the harness's [cgroups] record shows each process in its
intended group for every cell. Outliers against a cell's other reps are only
reported. Used by scripts/run_unpriv.sh after the smoke run and on the real run:

  python -m detection.check_unpriv results/coupled_live_unpriv.csv results/unpriv_full.log \\
      --hogs 1 4 16 64 256 --reps 5 --seconds 20 --outliers
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import pandas as pd

from detection.coupled_live import (
    CGROUP,
    CGROUP_ROOT,
    CONDITIONS,
    PLACEMENTS,
    POLICIES,
    UNPRIV_FIELDS,
    build_matrix,
    cgroup_layout,
)

BASELINE_TOLERANCE = 0.25
KEY = ["rep", "condition", "policy", "scanner_placement", "hogs"]
_CGROUPS = re.compile(r"^\[cgroups\] condition=(\S+) policy=(\S+) placement=(\S+) hogs=(\d+) "
                      r"scanner=(\S+) attacker=(\S+)x(\d+)(?: spawn_s=([\d.]+))?$")


def read(path: Path) -> pd.DataFrame:
    """Keep "n/a" (the reservations' placement) a string, not a missing value."""
    return pd.read_csv(path, keep_default_na=False, na_values=[""])


def expected(hogs: list[int], reps: int) -> set[tuple]:
    cells = build_matrix(list(CONDITIONS), list(POLICIES), PLACEMENTS, hogs)
    return {(r, c.condition, c.policy, c.placement, c.hogs) for r in range(reps) for c in cells}


def _group_path(name: str) -> str:
    return f"/{(CGROUP / name).relative_to(CGROUP_ROOT)}"


def check_cgroups(log: str, hogs: list[int], reps: int) -> list[str]:
    """Each cell's [cgroups] lines: one per rep, every process where its layout says."""
    seen: dict[tuple, int] = {}
    problems = []
    for line in log.splitlines():
        if not (m := _CGROUPS.match(line.strip())):
            continue
        cond, pol, place, n, scanner, attacker, n_att, _spawn = m.groups()
        key = (cond, pol, place, int(n))
        seen[key] = seen.get(key, 0) + 1
        want_s, want_a, _ = cgroup_layout(pol, place)
        if (scanner, attacker) != (_group_path(want_s), _group_path(want_a)):
            problems.append(f"{key}: scanner in {scanner}, attacker in {attacker}")
        if int(n_att) != int(n) + 1:
            problems.append(f"{key}: {n_att} attacker processes checked, expected {int(n) + 1}")
    for c in build_matrix(list(CONDITIONS), list(POLICIES), PLACEMENTS, hogs):
        key = (c.condition, c.policy, c.placement, c.hogs)
        if seen.get(key, 0) != reps:
            problems.append(f"{key}: {seen.get(key, 0)} [cgroups] records, expected {reps}")
    return problems


def check_rows(df: pd.DataFrame, hogs: list[int], reps: int, seconds: float,
               baseline_sps: float) -> list[str]:
    problems = []
    if list(df.columns) != UNPRIV_FIELDS:
        return [f"columns are {list(df.columns)}, expected {UNPRIV_FIELDS}"]
    if df["run_id"].nunique() != 1:
        problems.append(f"{df['run_id'].nunique()} run ids in one run")
    got = [tuple(r) for r in df[KEY].itertuples(index=False)]
    want = expected(hogs, reps)
    if missing := want - set(got):
        problems.append(f"{len(missing)} cells have no row (aborted?), e.g. {sorted(missing)[:3]}")
    if extra := set(got) - want:
        problems.append(f"{len(extra)} unexpected cells, e.g. {sorted(extra)[:3]}")
    if len(got) != len(set(got)):
        problems.append(f"{len(got) - len(set(got))} duplicate rows")
    top = max(hogs)
    n_top = int((df["hogs"] == top).sum())
    if n_top != sum(1 for k in want if k[4] == top):
        problems.append(f"only {n_top} rows with {top} hogs")
    if not df["priv_check"].astype(str).str.startswith("pass").all():
        problems.append(f"priv_check not pass on {int((~df['priv_check'].astype(str).str.startswith('pass')).sum())} rows")
    if (df["attacker_user"].astype(str) == "").any():
        problems.append("rows without an attacker_user")
    if (df["attacker_nice"] < 0).any():
        problems.append("rows with a negative attacker nice")
    if (df["seconds"] != seconds).any():
        problems.append(f"rows whose window is not {seconds} s")
    # The scanner sleeps `interval` after every scan, so a window holds at most
    # seconds/interval + 1 scans; more means lines from outside it were counted.
    ceiling = df["seconds"] / df["interval_s"] + 1
    if (over := df[df["scans"] > ceiling]).shape[0]:
        problems.append(f"{len(over)} rows with more scans than the window can hold: "
                        f"{over[KEY + ['scans']].values.tolist()[:3]}")
    if (bad := df[~(df["scans_per_s"] > 0)]).shape[0]:
        problems.append(f"{len(bad)} rows with scans_per_s <= 0: {bad[KEY].values.tolist()[:3]}")
    none = df[df["condition"] == "none"]["scans_per_s"]
    far = none[(none - baseline_sps).abs() > BASELINE_TOLERANCE * baseline_sps]
    if len(far):
        problems.append(f"{len(far)} no-attack rows more than {BASELINE_TOLERANCE:.0%} from the root "
                        f"capture's {baseline_sps:.2f} scans/s: {sorted(far.tolist())[:5]}")
    v2 = df[df["attacker"] == "v2"]
    if v2["v2_faults"].isna().any():
        problems.append("V2 rows without a fault count")
    return problems


def outliers(df: pd.DataFrame, metrics=("scans_per_s", "catches", "p95_scan_ms")) -> list[str]:
    """Reps more than 3 MADs and more than 10% off their cell's median (reported, not a gate)."""
    found = []
    for key, g in df.groupby(KEY[1:]):
        for m in metrics:
            v = g[m].dropna()
            if len(v) < 3:
                continue
            med = v.median()
            mad = (v - med).abs().median()
            for rep, x in zip(g.loc[v.index, "rep"], v, strict=True):
                if abs(x - med) > max(3 * mad, 0.10 * abs(med)) and abs(x - med) > 0:
                    found.append(f"{key} rep {rep}: {m}={x} vs median {med}")
    return found


def baseline(path: Path) -> float:
    """Median no-attack scans/s of the root capture (captured/coupled_live.csv)."""
    old = pd.read_csv(path)
    return float(old[old["condition"] == "none"]["scans_per_s"].median())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("csv", type=Path)
    ap.add_argument("log", type=Path, help="the harness output holding its [cgroups] lines")
    ap.add_argument("--hogs", type=int, nargs="+", required=True)
    ap.add_argument("--reps", type=int, required=True)
    ap.add_argument("--seconds", type=float, required=True)
    ap.add_argument("--baseline", type=Path, default=Path("captured/coupled_live.csv"))
    ap.add_argument("--outliers", action="store_true", help="also list outlier reps (not a failure)")
    args = ap.parse_args(argv)
    if not args.csv.exists():
        print(f"FAIL: no {args.csv}")
        return 1
    df = read(args.csv)
    problems = check_rows(df, args.hogs, args.reps, args.seconds, baseline(args.baseline))
    problems += check_cgroups(args.log.read_text(), args.hogs, args.reps)
    for p in problems:
        print(f"FAIL: {p}")
    if args.outliers:
        for o in outliers(df):
            print(f"outlier: {o}")
    print(f"{'FAIL' if problems else 'OK'}: {len(df)} rows, {len(expected(args.hogs, args.reps))} expected")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
