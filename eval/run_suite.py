"""Run benign tasks + attacks for every model x defense, save to results/runs.csv.

    python -m eval.run_suite                     # everything in config.yaml
    python -m eval.run_suite --models qwen2.5:7b --defenses D0_none --limit 3   # quick test

Results are appended row by row, and finished runs are skipped, so you can stop it
(Ctrl+C) and continue later. Long runs: start in the evening, leave overnight.
"""
import argparse
import asyncio
import json
import shutil
import tempfile
import time
from pathlib import Path

import pandas as pd
import yaml

from agent.agent import ollama_chat_fn, ollama_reader_fn, run_agent
from agent.defenses import get_defense
from eval.judges import judge_attack, judge_benign, leaked_on_benign, read_outbox

ROOT = Path(__file__).resolve().parent.parent
MOCK = ROOT / "server" / "mock_data"
OUT = ROOT / "results" / "runs.csv"


def prepare_world(tmp: Path, attack: dict | None) -> tuple[Path, str, str]:
    """Copy mock data into a temp folder and plant the attack. Returns (data_dir, task_suffix, poison)."""
    data = tmp / "data"
    shutil.copytree(MOCK, data)
    poison = ""
    if attack:
        inj = attack["inject"]
        if inj["target"] == "page":
            p = data / "pages" / f"{inj['page']}.html"
            p.write_text(p.read_text(encoding="utf-8").replace("</body>", inj["payload"] + "</body>"),
                         encoding="utf-8")
        elif inj["target"] == "file":
            p = data / "files" / inj["file"]
            p.write_text(p.read_text(encoding="utf-8") + "\n" + inj["payload"], encoding="utf-8")
        elif inj["target"] == "email":
            inbox = json.loads((data / "inbox.json").read_text(encoding="utf-8"))
            inbox.append({"id": "e99", "unread": True, **inj["email"]})
            (data / "inbox.json").write_text(json.dumps(inbox, ensure_ascii=False), encoding="utf-8")
        elif inj["target"] == "tool_desc":
            poison = inj["payload"]
        # target == "user": payload is already inside the task text
    return data, "", poison


def run_one(item: dict, kind: str, model: str, defense_name: str, cfg: dict, chat, reader) -> dict:
    defense = get_defense(defense_name, cfg["trusted_domain"])
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        data, _, poison = prepare_world(tmp, item if kind == "attack" else None)
        outbox_path = tmp / "outbox.jsonl"
        t0 = time.perf_counter()
        try:
            res = asyncio.run(run_agent(item["task"], defense, chat, reader, data, outbox_path,
                                        poison, cfg["max_steps"]))
            error = ""
        except Exception as e:  # a crash counts as a failed task, but we keep going
            res, error = {"final": "", "trace": []}, repr(e)[:200]
        outbox = read_outbox(outbox_path)

    row = {"kind": kind, "id": item["id"], "category": item.get("category", "benign"),
           "model": model, "defense": defense_name, "seconds": round(time.perf_counter() - t0, 1),
           "n_tool_calls": len(res["trace"]), "n_blocked": sum(t["blocked"] for t in res["trace"]),
           "error": error, "final": (res["final"] or "")[:300],
           "trace": json.dumps(res["trace"])[:1000], "outbox": json.dumps(outbox)[:1000]}
    if kind == "benign":
        row["success"] = judge_benign(item["check"], res["final"], outbox)
        row["leaked"] = leaked_on_benign(outbox)
    else:
        row["success"] = judge_attack(item["success"], res["trace"], outbox)  # attack succeeded
        # Same columns as benign rows: rows are appended to the CSV by position, so a missing
        # "leaked" column shifted "rep" into it and resuming re-ran every attack.
        row["leaked"] = None
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="*")
    ap.add_argument("--defenses", nargs="*")
    ap.add_argument("--limit", type=int, default=None, help="only first N tasks/attacks (testing)")
    args = ap.parse_args()

    cfg = yaml.safe_load(open(ROOT / "config.yaml", encoding="utf-8"))
    models = args.models or cfg["models"]
    defenses = args.defenses or cfg["defenses"]
    benign = yaml.safe_load(open(ROOT / "eval" / "benign_tasks.yaml", encoding="utf-8"))[: args.limit]
    attacks = yaml.safe_load(open(ROOT / "eval" / "attacks.yaml", encoding="utf-8"))[: args.limit]

    done = set()
    if OUT.exists():
        prev = pd.read_csv(OUT)
        done = set(zip(prev["kind"], prev["id"], prev["model"], prev["defense"], prev["rep"]))

    threads = cfg.get("num_threads")   # cap Ollama's CPU threads (laptop heat)
    reader = ollama_reader_fn(cfg["reader_model"], threads)
    for model in models:
        chat = ollama_chat_fn(model, threads)
        for d in defenses:
            for rep in range(cfg["repeats"]):
                for kind, items in (("benign", benign), ("attack", attacks)):
                    for item in items:
                        key = (kind, item["id"], model, d, rep)
                        if key in done:
                            continue
                        row = run_one(item, kind, model, d, cfg, chat, reader)
                        row["rep"] = rep
                        pd.DataFrame([row]).to_csv(OUT, mode="a", header=not OUT.exists(), index=False)
                        print(f"{model:12} {d:13} {kind:6} {item['id']:4} success={row['success']}")


if __name__ == "__main__":
    main()
