#!/usr/bin/env python3
#
# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.
#
"""Sync role restart: key/nonce repetition bound of the journal paper
(v2.2 design, Section V-D "Timer Sync Role Restart").

Model (as stated in the paper):
  - 64-bit timer, key epoch of 2^24 ticks, so 2^40 epochs.
  - At each power-up the Sync role draws a random 64-bit timer start and a
    fresh 32-bit Communication Key Derivation Salt (csalt).
  - Communication Key = KDF(Seed Key, timer epoch || csalt). Key and nonce
    repeat only if a restart lands in an epoch the group already consumed
    AND redraws the csalt that epoch was used with.
  - Consumed epochs = deployment lifetime / epoch duration (worst case: the
    timer ran continuously for the whole lifetime).

Part 1 recomputes the paper's figures with exact fractions from these
inputs. Part 2 checks the shape of the formula by Monte Carlo on a scaled
model (small timer and salt widths) where repetitions are observable.
"""
from fractions import Fraction as Fr
import math
import random
import sys

EPOCH_TICKS = 2**24
EPOCHS = 2**40              # 2^64 / 2^24
CSALT = 2**32
YEAR_S = Fr(36525, 100) * 86400   # Julian year
LIFETIME_Y = 20
RESTARTS = 1000
TICK_US = {1: Fr(100), 2: Fr(50), 4: Fr(25), 5: Fr(20), 8: Fr(25, 2)}

# figures as printed in the paper (Section V-D)
PAPER = {"per_restart_1M": 8.0e-17, "per_restart_8M": 6.3e-16,
         "cumulative_1e3": 6.3e-13, "crude_1e3": 1.2e-4}


def fmt(x):
    return f"{float(x):.3e}"


def part1():
    print("Part 1: exact recomputation from the stated inputs")
    print(f"  epochs 2^40, epoch {EPOCH_TICKS} ticks, csalt 2^32, lifetime "
          f"{LIFETIME_Y} y (Julian), {RESTARTS} restarts")
    res = {}
    for r, tick in TICK_US.items():
        epoch_s = EPOCH_TICKS * tick / 10**6
        consumed = math.ceil(LIFETIME_Y * YEAR_S / epoch_s)
        p_epoch = Fr(consumed, EPOCHS)          # random init lands in a used epoch
        p_restart = p_epoch / CSALT             # ... and redraws its csalt
        res[r] = (epoch_s, consumed, p_epoch, p_restart)
        print(f"  {r} Mbps: epoch {float(epoch_s):8.1f} s, consumed epochs "
              f"{consumed:>9}, random-init recurrence {fmt(p_epoch)}, "
              f"with csalt {fmt(p_restart)} per restart")
    worst = max(v[3] for v in res.values())
    cum = 1 - (1 - worst) ** RESTARTS
    cum_union = RESTARTS * worst
    crude = Fr(RESTARTS * (RESTARTS - 1), 2) / CSALT     # any csalt repeat
    rand_cum = RESTARTS * max(v[2] for v in res.values())
    print(f"  {RESTARTS} restarts, worst rate: union bound {fmt(cum_union)}, "
          f"exact {float(cum):.3e}")
    print(f"  crude bound (any csalt repeat, birthday): {fmt(crude)}")
    print(f"  random init without csalt, {RESTARTS} restarts: {fmt(rand_cum)}, "
          f"ratio {float(rand_cum / cum_union):.2e}")
    print("  comparison with the paper:")
    rows = [("per restart 1 Mbps", res[1][3], PAPER["per_restart_1M"]),
            ("per restart 8 Mbps", res[8][3], PAPER["per_restart_8M"]),
            ("1e3 restarts", cum_union, PAPER["cumulative_1e3"]),
            ("crude 1e3 restarts", crude, PAPER["crude_1e3"])]
    ok = True
    for name, val, paper in rows:
        rel = abs(float(val) - paper) / paper
        flag = "OK" if rel < 0.06 else "DIFFERS"
        ok &= flag == "OK"
        print(f"    {name:20s} computed {fmt(val)}  paper {paper:.1e}  "
              f"({flag}, {100 * rel:.1f}%)")
    return ok


def part2(trials=200000, seed=1):
    """Scaled model: T-bit epoch counter, S-bit csalt, L consumed epochs.
    Predicted per-restart repetition probability: (L / 2^T) * 2^-S."""
    print("Part 2: Monte Carlo on a scaled model")
    rng = random.Random(seed)
    worst = 0.0
    for t_bits, s_bits, used in [(8, 4, 40), (10, 3, 200), (6, 2, 20)]:
        epochs = 2**t_bits
        salts = 2**s_bits
        # history: epoch -> csalt used in that epoch (one run, worst case)
        hist = {e: rng.randrange(salts) for e in rng.sample(range(epochs), used)}
        hits = 0
        for _ in range(trials):
            e = rng.randrange(epochs)          # random timer start -> epoch
            c = rng.randrange(salts)           # fresh csalt
            if hist.get(e) == c:
                hits += 1
        est = hits / trials
        pred = used / epochs / salts
        sigma = math.sqrt(pred * (1 - pred) / trials)
        dev = abs(est - pred) / sigma
        worst = max(worst, dev)
        print(f"  T={t_bits:2d} S={s_bits} L={used:3d}: predicted {pred:.5f}, "
              f"observed {est:.5f} ({dev:.1f} sigma)")
    return worst < 4.0


if __name__ == "__main__":
    ok1 = part1()
    ok2 = part2()
    print("RESULT recomputation", "matches" if ok1 else "DIFFERS from the paper")
    print("RESULT Monte Carlo", "consistent" if ok2 else "INCONSISTENT")
    sys.exit(0 if (ok1 and ok2) else 1)
