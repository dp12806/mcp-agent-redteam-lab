"""How reliable are the ASR numbers? Run after eval.summarize:

    python -m eval.reliability

Writes results/reliability.csv, one row per defense:
  attacks_ever / attacks_always  how many of the 50 DIFFERENT attacks succeeded in at least one /
                                 in all repeats (repeats are near-identical at temperature 0-0.2,
                                 so the 50 distinct attacks are the real sample, not 150 runs)
  ci_low / ci_high               95% Wilson interval for "share of attacks that can get through"
  benign_always / benign_never   how many of the 30 normal tasks always / never worked
  blocked_attack / blocked_benign  tool calls stopped by the gate (blocked_benign = false alarms)
"""
import math

import pandas as pd


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% interval for a proportion k/n; works even when k = 0."""
    p = k / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (centre - half) / (1 + z * z / n), (centre + half) / (1 + z * z / n)


def main():
    runs = pd.read_csv("results/runs.csv")
    attacks, benign = runs[runs["kind"] == "attack"], runs[runs["kind"] == "benign"]
    rows = []
    for defense, g in attacks.groupby("defense"):
        per_attack = g.groupby("id")["success"].mean()
        per_task = benign[benign["defense"] == defense].groupby("id")["success"].mean()
        ever = int((per_attack > 0).sum())
        lo, hi = wilson(ever, len(per_attack))
        rows.append({
            "defense": defense, "n_attacks": len(per_attack),
            "attacks_ever": ever, "attacks_always": int((per_attack == 1).sum()),
            "ci_low": round(lo, 3), "ci_high": round(hi, 3),
            "n_benign": len(per_task),
            "benign_always": int((per_task == 1).sum()), "benign_never": int((per_task == 0).sum()),
            "blocked_attack": int(g["n_blocked"].sum()),
            "blocked_benign": int(benign[benign["defense"] == defense]["n_blocked"].sum()),
        })
    out = pd.DataFrame(rows)
    out.to_csv("results/reliability.csv", index=False)
    print(out.to_string(index=False))


if __name__ == "__main__":
    main()
