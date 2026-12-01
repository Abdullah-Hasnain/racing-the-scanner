# The coupled attack with an unprivileged attacker (#71)

The first real-kernel run (`captured/coupled_live.csv`, `detection/README.md`)
gave the attacker nice -20, which takes root or `CAP_SYS_NICE`. This run asks
the same question of an ordinary user.

## Threat model

- **Attacker:** an ordinary local user (`rts-attacker`): no root, no
  capabilities, nice 0. It cannot raise its priority, change scheduling
  policy or move itself between cgroups. Its only lever is how many runnable
  processes it starts (1 to 256 CPU hogs, plus V1 or V2).
- **Defender:** root. It owns the scanner, which stays root, and may put it in
  its own cgroup or give it `SCHED_FIFO`.

Each attacker process drops privileges before exec in this order: pin to the
core, then `setgroups([])`, `setgid`, `setuid`, then nice. Then it checks
itself: `CapEff` must be 0 and `setpriority(-1)` must fail with
`PermissionError`. The harness also reads `/proc/<pid>/status` for every
attacker process (all four uids, `CapEff`). A failure aborts the cell and
writes no row. Every row's `priv_check` is `pass:<n>`, where n is the number of
processes checked (hogs + 1).

## Run matrix

`pkexec "$PWD/scripts/run_unpriv.sh"` runs `detection/coupled_live.py
--attacker-user rts-attacker --attacker-nice 0 --scanner-placement shared separate
--hogs 1 4 16 64 256 --reps 5 --seconds 20`. Everything is pinned to CPU 2 (a
P-core) of an i7-14700F, bare metal, kernel 7.0.0-44. The scanner sleeps 37 ms
between scans. The run used commit badb54b, run `20261201-234659`, and the data
is in `captured/coupled_live_unpriv.csv`.

| conditions | hogs | scanner setups | cells |
|---|---|---|---|
| `none` (V1), `hiding` (V2) | 0 | 4 | 8 |
| `starvation` (V1 + hogs), `coupled` (V2 + hogs) | 1, 4, 16, 64, 256 | 4 | 40 |

That is 48 cells per rep and 240 rows over 5 reps. The four scanner setups are
listed below. Each cell logs which cgroup the scanner and every attacker process
were actually in, and the checker compares that with the intended layout.

| setup | scanner | attacker |
|---|---|---|
| EEVDF, shared | same cgroup as the attacker, nice 0 | that cgroup |
| EEVDF, separate | sibling cgroup `system`, weight 100 | sibling cgroup `user`, weight 100 |
| `cgroup_weight` (reservation) | own cgroup, weight 10000 | own cgroup, weight 100 |
| `sched_fifo` (reservation) | SCHED_FIFO 10, same cgroup as the attacker | that cgroup |

"Separate" mimics systemd's default split: services under `system.slice` and
users under `user.slice`, at weight 100 each. Both groups are siblings under
the harness's own `/sys/fs/cgroup/rts-coupled`, not the real slices.

The harness refuses to start unless `/sys/kernel/sched_ext/state` reads
`disabled`, and it checks that again before every cell. The log shows it
disabled at the start and at the end.

Before this run, a smoke run gated the real one: 1 rep, 3 s, hogs 1 and 256.
`detection/check_unpriv.py` checked it, and the same checks then passed on the
real run:

- every cell present, with no duplicates
- `priv_check` passed on every row
- scans/s above 0
- no window holding more scans than 20 s / 37 ms + 1 allows
- the no-attack rows within 25% of the root capture's 26.75 scans/s
- the cgroup record for every cell matches the intended layout

The first attempt at this run was stopped and is not used. Its harness counted
scans by when it read each line, so scans buffered while 256 hogs were being
spawned (about 1 s) landed in the window. Some protected cells came out above
the ceiling: 546 to 554 scans against at most 541. The harness now timestamps
each line when it arrives, and the checker fails any cell above the ceiling. The
4-hog root capture is not affected: spawning 4 hogs takes about 0.03 s, and its
protected rows hold 537 to 538 scans.

## Results

These are medians over 5 reps, with the min to max range in brackets.

- **scans/s:** no attack is about 26.75.
- **p95 scan ms:** the time one scan takes, not the wait between scans.
- **V2 catches:** scans in the 20 s window that saw V2's marker. Under
  `starvation` every scan catches V1, so that column is left out there.

**starvation (V1 + hogs), scans/s**

| hogs | EEVDF shared | EEVDF separate | cpu.weight | SCHED_FIFO |
|---|---|---|---|---|
| 1 | 26.70 (26.55-26.70) | 26.65 (26.55-26.70) | 26.80 | 26.85 |
| 4 | 26.20 (25.85-26.20) | 26.70 (26.60-26.70) | 26.80 | 26.85 |
| 16 | 24.40 (23.80-24.45) | 26.70 (26.65-26.70) | 26.80 | 26.90 |
| 64 | 18.65 (17.35-19.05) | 26.65 (26.65-26.70) | 26.85 | 26.85 |
| 256 | **8.55** (8.15-8.85) | 26.70 (26.65-26.70) | 26.85 | 26.85 |
| root attacker, nice -20, 4 hogs | 2.95 | | 26.85 | 26.90 |

**coupled (V2 + hogs)**

| hogs | setup | scans/s | p95 scan ms | V2 catches |
|---|---|---|---|---|
| 1 | EEVDF shared | 26.80 | 0.15 | 53 (51-54) |
| 4 | EEVDF shared | 26.55 (26.50-26.55) | 0.15 | 55 (51-58) |
| 16 | EEVDF shared | 25.50 | 0.15 | 55 (50-55) |
| 64 | EEVDF shared | 21.70 (21.55-21.85) | 0.16 | 53 (42-61) |
| 256 | EEVDF shared | **12.90** (12.60-13.00) | 0.20 | **27** (22-38) |
| 1-256 | EEVDF separate | 26.80-26.85 | 0.14-0.19 | 53-64 |
| 1-256 | cpu.weight | 26.90 | 0.14-0.19 | 53-67 |
| 1-256 | SCHED_FIFO | 26.90-26.95 | 0.14-0.19 | 54-66 |
| 4 | root attacker, nice -20, EEVDF | 4.70 | 0.20 | 15 |

With no hogs (`hiding`), every setup ran at 26.80 to 26.85 scans/s and caught
V2 54 to 55 times. The full per-cell table is the CSV. The figure is
`figures/G3_unprivileged.png` (`python -m analysis.make_graphs`): one line per
setup against the hog count, with the root attacker as a cross.

### What else the data shows

- **EEVDF separate holds completely.** No rep drops below 26.55 scans/s,
  even at 256 hogs. Its sibling group gets half the core whatever the
  other group runs, and the scanner needs about 1%.
- **EEVDF shared degrades smoothly, never sharply.** With 256 hogs the scanner
  still makes 32% of its scans under starvation and 48% under the coupled
  attack. It catches V2 27 times in 20 s, against 15 for the root attacker with
  4 hogs. Every unprivileged cell is milder than the root attacker's 4-hog
  cell.
- **Scan time is not where the loss is.** p95 scan time rises from about 0.15
  to 0.19 ms (coupled) and from 0.27 to 0.33 ms (starvation) at 256 hogs. It
  rises the same way under every setup, including SCHED_FIFO, so it is not
  starvation. Plausibly it is cache pressure from 256 processes on one core.
  The loss is the scanner waiting longer for its turn between scans: about
  117 ms instead of 37 ms at 256 hogs under starvation.
- **Protected catches rise with hogs:** about 53 at 1 hog, 60 to 67 at 16 or
  more. V2 made 208 to 219 faults in every rep, so it re-exposed as often as
  before. One possible cause is that V2 shares its group with the hogs and
  waits longer to re-hide, so each exposure lasts longer. This is observed, not
  explained.
- **Outliers** (more than 3 MADs and more than 10% from their cell's median,
  reported but not a gate): 28 of 720 rep values. 20 are rep 0 having a
  higher p95 scan time (for example 0.41 vs 0.28 ms), which looks like
  warm-up. Two more are p95 values in other reps, and 6 are catch counts
  within the cell's normal spread (for example 38 vs a median of 27). No cell was rerun or dropped.

## Conclusion

The default Linux layout already protects the scanner from an unprivileged
attacker. When the scanner runs as a system service and the attacker as a
logged-in user, systemd's equal-weight `system.slice` / `user.slice` split held
the scanner at full rate up to 256 hogs, with no extra reservation. The
attacker only hurts the scanner when they share one CPU group. Even then, 256
hogs cost the scanner 68% of its scans under starvation and 52% under the
coupled attack. The root attacker's 4 hogs at nice -20 cost more: 89% and 82%.

This weakens the real-kernel motivation for the "stock scheduler starves the
scanner" claim. That claim needs either a privileged attacker or an attacker
in the scanner's own CPU group. It does not weaken the reservation result:
cpu.weight and SCHED_FIFO held at every hog count. The default split that
protects the scanner is itself a cgroup weight reservation, set up by systemd
and not by the defender. The simulation's ML-vs-mimicry result is untouched.

### Where "shared" still happens

On this machine (systemd 259) the cpu controller is on between `system.slice`
and `user.slice`, and between users inside `user.slice`. It is not on inside
`system.slice`: its `cgroup.subtree_control` lists only `memory pids`. So all
system services share one CPU group. A compromised unprivileged service
account, such as a web server's user, runs in the same CPU group as a scanner
service. That is the "shared" case, the one where 256 hogs cut the scanner to
8.55 scans/s. The same holds wherever the scanner and the attacker end up in
one cgroup: one container, a host without the cpu controller, or a scanner
started inside the attacker's own session. Only this machine's layout was
checked. Other distributions and systemd versions may enable the controller
differently.
