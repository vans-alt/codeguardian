"""Precision / recall / F1 of a report against the seeded ground truth (section 8.2).

    python -m evaluation.evaluate data/reports/<scan_id>/report.json
    python -m evaluation.evaluate report.json --csv evaluation/results.csv --label "prompt v2, top-k 6"

A finding matches a seeded defect when the file is the same, the line is within
+-3 lines and the category is the same. Each defect matches at most once.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_truth(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return [{**r, "line": int(r["line"])} for r in csv.DictReader(f)]


def evaluate(report: dict, truth: list[dict], tolerance: int = 3) -> dict:
    findings = report["findings"]
    unmatched = list(truth)
    tp, fp = [], []
    for f in findings:
        cands = [t for t in unmatched if t["file"] == f["file_path"] and t["category"] == f["category"]
                 and abs(t["line"] - f["start_line"]) <= tolerance]
        hit = min(cands, key=lambda t: abs(t["line"] - f["start_line"])) if cands else None
        if hit:
            unmatched.remove(hit)
            tp.append((f["id"], hit["id"]))
        else:
            fp.append(f)
    precision = len(tp) / len(findings) if findings else 0.0
    recall = len(tp) / len(truth) if truth else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    by_cat = defaultdict(lambda: [0, 0])
    for t in truth:
        by_cat[t["category"]][1] += 1
    for _, tid in tp:
        cat = next(t["category"] for t in truth if t["id"] == tid)
        by_cat[cat][0] += 1
    return {"precision": precision, "recall": recall, "f1": f1, "true_positives": len(tp),
            "false_positives": len(fp), "missed": [t["id"] for t in unmatched],
            "fp_titles": [f"{f['id']} {f['file_path']}:{f['start_line']} {f['title']}" for f in fp],
            "recall_by_category": {k: f"{v[0]}/{v[1]}" for k, v in by_cat.items()},
            "vulnerability_recall": by_cat["vulnerability"][0] / max(1, by_cat["vulnerability"][1])}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--truth", default=str(HERE / "ground_truth.csv"))
    ap.add_argument("--csv", help="append a results row to this CSV (evaluation sheet)")
    ap.add_argument("--label", default="baseline")
    a = ap.parse_args()
    r = evaluate(json.loads(Path(a.report).read_text(encoding="utf-8")), load_truth(Path(a.truth)))
    print(f"Precision {r['precision']:.0%}  Recall {r['recall']:.0%}  F1 {r['f1']:.2f}  "
          f"(vulnerability recall {r['vulnerability_recall']:.0%})")
    print("Recall by category:", r["recall_by_category"])
    print("Missed:", ", ".join(r["missed"]) or "none")
    if r["fp_titles"]:
        print("False positives:")
        for t in r["fp_titles"]:
            print("  -", t)
    target = r["recall"] >= 0.8 and r["precision"] >= 0.8
    print("Success criteria (>=80% recall, <=20% false positives):", "MET" if target else "NOT MET")
    if a.csv:
        new = not Path(a.csv).exists()
        with open(a.csv, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(["timestamp", "label", "precision", "recall", "f1", "vuln_recall", "tp", "fp", "missed"])
            w.writerow([datetime.now().isoformat(timespec="seconds"), a.label, f"{r['precision']:.3f}", f"{r['recall']:.3f}",
                        f"{r['f1']:.3f}", f"{r['vulnerability_recall']:.3f}", r["true_positives"], r["false_positives"],
                        " ".join(r["missed"])])


if __name__ == "__main__":
    main()
