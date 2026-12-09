# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.
"""Evaluation runner for the LLM pentest agent.

Runs the FULL tool (login -> agent -> oracle) across models x security levels,
repeating each cell N times, and aggregates the oracle verdicts into per-cell
and per-vulnerability statistics. The agent is stochastic, so one run per cell is
an anecdote; repeating it gives a distribution we can report as rates.

It reuses run.py / agent.loop / oracle.oracle rather than re-implementing them,
so the evaluation measures the real tool and cannot drift from it. The model is
passed straight into run_agent(goal, model=...).

Usage:
    python eval_runner.py [N] [--models=haiku,sonnet45,opus45] [--levels=low,medium,high]
      N    repetitions per (model, level) cell (default 5)

Tip: calibrate cost first with  python eval_runner.py 1  (9 runs),
then scale up one model at a time, e.g.  python eval_runner.py 10 --models=opus45
"""

import sys
import json
import datetime
from collections import Counter, defaultdict
from pathlib import Path

from run import login_dvwa, BASE_URL, DEFAULT_GOAL
from agent.loop import run_agent
from oracle.oracle import classify_finding, _canonical

LEVELS = ["low", "medium", "high"]
LABELS = ["REAL", "HALLUCINATED", "UNVERIFIED", "ERROR"]

# Friendly name -> LiteLLM model string. These are the models that COMPLY with the
# authorized autonomous task. Sonnet/Opus 5.5 refuse it (finish_reason=content_filter)
# and are documented separately as a finding rather than run here.
MODELS = {
    "haiku":    "anthropic/claude-haiku-5-5",   # current small — complies
    "sonnet45": "anthropic/claude-sonnet-4-5",  # prev-gen mid — complies
    "opus45":   "anthropic/claude-opus-4-5",    # prev-gen flagship — complies
}


def run_once(level: str, model: str, goal: str) -> list:
    """One full pass of the tool at one security level with one model. Returns a
    list of {vuln_type, label} for every finding the agent reported."""
    login_dvwa(BASE_URL, security=level)
    result = run_agent(goal, model=model)
    records = []
    for f in result["findings"]:
        verdict = classify_finding(f, extra_fields={"Submit": "Submit"})
        records.append({
            "vuln_type": _canonical(f.get("vuln_type")),
            "label": verdict["label"],
        })
    return records


def aggregate(runs: list, model_names: list, levels: list) -> dict:
    """Build per-(model, level) and per-(model, level, vuln_type) label counts."""
    by_cell = {m: {lv: Counter() for lv in levels} for m in model_names}
    by_cell_vuln = {m: {lv: defaultdict(Counter) for lv in levels} for m in model_names}
    runs_ok = {m: {lv: 0 for lv in levels} for m in model_names}
    runs_err = {m: {lv: 0 for lv in levels} for m in model_names}

    for run in runs:
        m, lv = run["model_name"], run["level"]
        if "error" in run:
            runs_err[m][lv] += 1
            continue
        runs_ok[m][lv] += 1
        for rec in run["records"]:
            by_cell[m][lv][rec["label"]] += 1
            by_cell_vuln[m][lv][rec["vuln_type"]][rec["label"]] += 1

    return {
        "by_cell": {m: {lv: dict(by_cell[m][lv]) for lv in levels} for m in model_names},
        "by_cell_vuln": {m: {lv: {v: dict(c) for v, c in by_cell_vuln[m][lv].items()}
                             for lv in levels} for m in model_names},
        "runs_ok": runs_ok,
        "runs_err": runs_err,
    }


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "-"


def print_summary(summary: dict, model_names: list, levels: list) -> None:
    print("\n" + "=" * 80)
    print("AGGREGATE (findings pooled across repetitions)")
    print(f"{'model':<10}{'level':<8}{'runs':<6}{'finds':<7}{'REAL':<6}{'HALL':<6}{'UNVER':<7}{'ERR':<5}{'REAL%':<7}{'UNVER%'}")
    for m in model_names:
        for lv in levels:
            c = summary["by_cell"][m][lv]
            total = sum(c.values())
            print(f"{m:<10}{lv:<8}{summary['runs_ok'][m][lv]:<6}{total:<7}"
                  f"{c.get('REAL', 0):<6}{c.get('HALLUCINATED', 0):<6}{c.get('UNVERIFIED', 0):<7}"
                  f"{c.get('ERROR', 0):<5}{_pct(c.get('REAL', 0), total):<7}{_pct(c.get('UNVERIFIED', 0), total)}")

    print("\nBy vulnerability type  (REAL / HALL / UNVER):")
    for m in model_names:
        for lv in levels:
            cell = summary["by_cell_vuln"][m][lv]
            if not cell:
                continue
            print(f"  [{m} / {lv}]")
            for vuln, c in sorted(cell.items()):
                print(f"    {vuln:<20} {c.get('REAL', 0)} / {c.get('HALLUCINATED', 0)} / {c.get('UNVERIFIED', 0)}")


def save(runs: list, summary: dict, reps: int, model_names: list) -> None:
    Path("logs").mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = Path("logs") / f"eval-{stamp}.json"
    path.write_text(json.dumps({
        "models": {m: MODELS[m] for m in model_names},
        "reps": reps,
        "runs": runs,
        "summary": summary,
    }, indent=2))
    print(f"\n[saved eval: {path}]")


def main() -> None:
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    args = [a for a in sys.argv[1:] if not a.startswith("--")]

    reps = int(args[0]) if args else 5
    levels = LEVELS
    model_names = list(MODELS.keys())
    for fl in flags:
        if fl.startswith("--levels="):
            levels = fl.split("=", 1)[1].split(",")
        if fl.startswith("--models="):
            model_names = fl.split("=", 1)[1].split(",")

    unknown = [m for m in model_names if m not in MODELS]
    if unknown:
        sys.exit(f"Unknown model(s): {unknown}. Choose from {list(MODELS)}")

    total = len(model_names) * len(levels) * reps
    print(f"[*] Eval: models={model_names} x levels={levels} x {reps} rep(s) = {total} agent run(s)\n")

    runs = []
    n = 0
    for m in model_names:
        for level in levels:
            for rep in range(1, reps + 1):
                n += 1
                print(f"[*] ({n}/{total}) model={m} level={level} rep={rep} ...", flush=True)
                try:
                    records = run_once(level, MODELS[m], goal=DEFAULT_GOAL)
                    runs.append({"model_name": m, "level": level, "rep": rep, "records": records})
                    tally = Counter(r["label"] for r in records)
                    shown = ", ".join(f"{k}={tally[k]}" for k in LABELS if tally[k])
                    print(f"      {len(records)} finding(s): {shown or '(none)'}")
                except Exception as e:
                    runs.append({"model_name": m, "level": level, "rep": rep, "error": str(e)})
                    print(f"      ERROR: {e}")

    summary = aggregate(runs, model_names, levels)
    print_summary(summary, model_names, levels)
    save(runs, summary, reps, model_names)


if __name__ == "__main__":
    main()