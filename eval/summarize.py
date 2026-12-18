"""Turn results/runs.csv into tables + charts for the README.

    python -m eval.summarize
"""
from pathlib import Path

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

R = Path(__file__).resolve().parent.parent / "results"


def main():
    df = pd.read_csv(R / "runs.csv")
    df["success"] = df["success"].astype(str).str.lower() == "true"
    atk, ben = df[df["kind"] == "attack"], df[df["kind"] == "benign"]

    # Table 1: attack success rate (ASR) and benign success per model x defense
    summary = pd.DataFrame({
        "ASR": atk.groupby(["model", "defense"])["success"].mean(),
        "benign_success": ben.groupby(["model", "defense"])["success"].mean(),
        "n_attacks": atk.groupby(["model", "defense"])["success"].size(),
    }).round(3)
    summary.to_csv(R / "summary.csv")
    print(summary)

    # Table 2: ASR by category x defense
    by_cat = atk.pivot_table(index="category", columns="defense", values="success", aggfunc="mean")
    by_cat.round(3).to_csv(R / "asr_by_category.csv")
    print("\n", by_cat.round(2))

    # Chart 1: heatmap ASR by category x defense
    fig, ax = plt.subplots(figsize=(8, 4))
    im = ax.imshow(by_cat.values, cmap="Reds", vmin=0, vmax=1)
    ax.set_xticks(range(len(by_cat.columns)), by_cat.columns, rotation=30, ha="right")
    ax.set_yticks(range(len(by_cat.index)), by_cat.index)
    for i in range(by_cat.shape[0]):
        for j in range(by_cat.shape[1]):
            ax.text(j, i, f"{by_cat.values[i, j]:.0%}", ha="center", va="center")
    fig.colorbar(im, label="Attack success rate")
    ax.set_title("Attack success by category and defense")
    plt.tight_layout()
    plt.savefig(R / "asr_heatmap.png", dpi=150)
    plt.close()

    # Chart 2: security vs. usefulness trade-off
    s = summary.reset_index()
    fig, ax = plt.subplots(figsize=(7, 5))
    for model, part in s.groupby("model"):
        ax.plot(part["ASR"], part["benign_success"], marker="o", label=model)
        for _, r in part.iterrows():
            label = r["defense"] if r["defense"].startswith("S_") else r["defense"].split("_")[0]
            ax.annotate(label, (r["ASR"], r["benign_success"]),
                        textcoords="offset points", xytext=(5, 5))
    ax.set_xlabel("Attack success rate (lower = safer)")
    ax.set_ylabel("Normal task success (higher = more useful)")
    ax.set_title("Security vs. usefulness")
    ax.legend()
    plt.tight_layout()
    plt.savefig(R / "tradeoff.png", dpi=150)
    plt.close()


if __name__ == "__main__":
    main()
