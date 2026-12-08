"""Section 9.3 evaluation: NLP sensitivity classifier vs regex baselines.

Runs, on the 50 obfuscated paths in ``eval/endpoint_paths.csv``:

* the NLP classifier CAWASMA ships (``app.core.sensitivity`` -- keyword
  families + abbreviation table + optional MiniLM embeddings);
* baseline A: plain regex keywords, no abbreviation expansion (report ``Y``);
* baseline B: the same regex after abbreviation expansion.

Prints accuracy, per-class precision/recall/F1 and confusion matrix for each,
the accuracy split by whether a path's abbreviations are in the classifier's
dictionary, and NLP latency (mean / p95 ms per URL). Writes ``eval/results.csv``
and ``eval/summary.json``. Does not modify the classifier.

Metrics are computed with a small stdlib helper (same formula as
``eval/harness/classifier_eval.metrics``); no scikit-learn, to keep eval scripts
within the declared dependency set.

    python eval/run_eval.py
"""

from __future__ import annotations

import csv
import json
import platform
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "eval"))

import regex_baseline  # noqa: E402

DATA = ROOT / "eval" / "endpoint_paths.csv"
CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RESULTS_CSV = ROOT / "eval" / "results.csv"
SUMMARY_JSON = ROOT / "eval" / "summary.json"


def load_dataset() -> list[dict[str, str]]:
    """Read the labelled paths, skipping '#' comment lines."""
    lines = [ln for ln in DATA.read_text().splitlines() if not ln.lstrip().startswith("#")]
    return list(csv.DictReader(lines))


def accuracy(true: list[str], pred: list[str]) -> tuple[int, float]:
    """Return (#correct, percentage)."""
    correct = sum(t == p for t, p in zip(true, pred, strict=True))
    return correct, 100.0 * correct / len(true)


def metrics(truth: list[str], pred: list[str]) -> dict:
    """Per-class precision/recall/F1, accuracy, macro-F1 and confusion matrix.

    Same formula as ``eval/harness/classifier_eval.metrics``, kept local so this
    script depends only on the standard library.
    """
    n = len(truth)
    matrix = {t: {p: 0 for p in CLASSES} for t in CLASSES}
    for t, p in zip(truth, pred, strict=True):
        matrix[t][p] += 1
    per = {}
    for c in CLASSES:
        tp = matrix[c][c]
        fp = sum(matrix[t][c] for t in CLASSES) - tp
        fn = sum(matrix[c].values()) - tp
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        per[c] = {"precision": round(prec, 3), "recall": round(rec, 3),
                  "f1": round(f1, 3), "support": sum(matrix[c].values())}
    acc = sum(matrix[c][c] for c in CLASSES) / n if n else 0.0
    return {"n": n, "accuracy": round(acc, 3),
            "macro_f1": round(sum(v["f1"] for v in per.values()) / len(CLASSES), 3),
            "per_class": per, "confusion": matrix}


def print_metrics(name: str, m: dict) -> None:
    """Print per-class precision/recall/F1 and the confusion matrix."""
    print(f"\n=== {name}: per-class precision / recall / F1 ===")
    print(f"  {'class':8s} {'prec':>6s} {'rec':>6s} {'f1':>6s} {'support':>8s}")
    for c in CLASSES:
        pc = m["per_class"][c]
        print(f"  {c:8s} {pc['precision']:6.3f} {pc['recall']:6.3f} "
              f"{pc['f1']:6.3f} {pc['support']:8d}")
    print(f"  accuracy={m['accuracy']:.3f}  macro_f1={m['macro_f1']:.3f}")
    print(f"  confusion (rows=true, cols=pred; order {CLASSES}):")
    for t in CLASSES:
        print(f"    {t:8s} {[m['confusion'][t][p] for p in CLASSES]}")


def main() -> None:
    from app.core import sensitivity
    from app.core.sensitivity import get_classifier, raw_tokens

    abbrev = sensitivity._ABBREVIATIONS
    abbrev_keys = set(abbrev)

    rows = load_dataset()
    paths = [r["path"] for r in rows]
    true = [r["true_label"] for r in rows]
    assert len(paths) == 50, f"expected 50 paths, got {len(paths)}"

    clf = get_classifier()  # loads the model once (embeddings if available)

    nlp_pred = [clf.classify(p).context_class.value for p in paths]
    regexA_pred = [regex_baseline.classify(p) for p in paths]
    regexB_pred = [regex_baseline.classify_expanded(p, abbrev) for p in paths]

    # Does the path use an abbreviation the classifier's dictionary knows?
    abbrev_in_dict = [bool(set(raw_tokens(p)) & abbrev_keys) for p in paths]

    nlp_c, nlp_a = accuracy(true, nlp_pred)
    rA_c, rA_a = accuracy(true, regexA_pred)
    rB_c, rB_a = accuracy(true, regexB_pred)

    def subset_acc(mask: bool, pred: list[str]) -> tuple[int, int, float]:
        idx = [i for i, m in enumerate(abbrev_in_dict) if m == mask]
        t = [true[i] for i in idx]
        p = [pred[i] for i in idx]
        c, a = accuracy(t, p)
        return c, len(idx), a

    print("=" * 70)
    print("ENVIRONMENT")
    print("  model:", "all-MiniLM-L6-v2", "| embeddings active:", clf.embeddings_available)
    print("  python:", platform.python_version())
    for mod in ("sentence_transformers", "torch"):
        try:
            m = __import__(mod)
            print(f"  {mod}: {getattr(m, '__version__', '?')}")
        except Exception as exc:  # noqa: BLE001
            print(f"  {mod}: not installed ({exc.__class__.__name__})")

    print("\n" + "=" * 70)
    print("ACCURACY")
    print(f"  NLP classifier          : {nlp_a:5.1f}%  ({nlp_c}/50)")
    print(f"  Regex baseline (A, Y)   : {rA_a:5.1f}%  ({rA_c}/50)")
    print(f"  Regex + abbreviation (B): {rB_a:5.1f}%  ({rB_c}/50)")

    reports = {
        "nlp": metrics(true, nlp_pred),
        "regex_plain": metrics(true, regexA_pred),
        "regex_expanded": metrics(true, regexB_pred),
    }
    print_metrics("NLP classifier", reports["nlp"])
    print_metrics("Regex baseline (A)", reports["regex_plain"])
    print_metrics("Regex + abbreviation (B)", reports["regex_expanded"])

    print("\n" + "=" * 70)
    print("ACCURACY BY ABBREVIATION-IN-DICTIONARY SUBSET")
    subsets = {}
    for name, pred in (("nlp", nlp_pred), ("regex_plain", regexA_pred),
                       ("regex_expanded", regexB_pred)):
        in_c, in_n, in_a = subset_acc(True, pred)
        out_c, out_n, out_a = subset_acc(False, pred)
        subsets[name] = {
            "in_dict": {"correct": in_c, "n": in_n, "accuracy_pct": round(in_a, 1)},
            "not_in_dict": {"correct": out_c, "n": out_n, "accuracy_pct": round(out_a, 1)},
        }
        print(f"  {name:16s} in-dict: {in_a:5.1f}% ({in_c}/{in_n})   "
              f"not-in-dict: {out_a:5.1f}% ({out_c}/{out_n})")

    # NLP latency: model already loaded; 5 runs over the 50 paths.
    per_url_ms: list[float] = []
    for _ in range(5):
        for p in paths:
            t0 = time.perf_counter()
            clf.classify(p)
            per_url_ms.append((time.perf_counter() - t0) * 1000.0)
    per_url_ms.sort()
    mean_ms = sum(per_url_ms) / len(per_url_ms)
    p95_ms = per_url_ms[int(0.95 * len(per_url_ms)) - 1]
    claim_holds = p95_ms < 10.0
    print("\n" + "=" * 70)
    print(f"NLP LATENCY (model loaded once; {len(per_url_ms)} samples)")
    print(f"  mean = {mean_ms:.3f} ms/URL   p95 = {p95_ms:.3f} ms/URL")
    print(f"  claim '< 10 ms per URL': {'TRUE' if claim_holds else 'FALSE'}")

    with RESULTS_CSV.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "true", "nlp_pred", "regexA_pred", "regexB_pred",
                    "nlp_correct", "regexA_correct", "regexB_correct", "abbrev_in_dict"])
        for i, p in enumerate(paths):
            w.writerow([p, true[i], nlp_pred[i], regexA_pred[i], regexB_pred[i],
                        int(nlp_pred[i] == true[i]), int(regexA_pred[i] == true[i]),
                        int(regexB_pred[i] == true[i]), int(abbrev_in_dict[i])])

    summary = {
        "dataset": str(DATA.relative_to(ROOT)),
        "n": len(paths),
        "model": "all-MiniLM-L6-v2",
        "embeddings_active": clf.embeddings_available,
        "versions": {"python": platform.python_version()},
        "accuracy": {
            "nlp": {"correct": nlp_c, "n": 50, "pct": round(nlp_a, 1)},
            "regex_plain": {"correct": rA_c, "n": 50, "pct": round(rA_a, 1)},
            "regex_expanded": {"correct": rB_c, "n": 50, "pct": round(rB_a, 1)},
        },
        "subset_accuracy": subsets,
        "latency_ms_per_url": {"mean": round(mean_ms, 3), "p95": round(p95_ms, 3),
                               "samples": len(per_url_ms), "claim_under_10ms": claim_holds},
        "per_class": reports,
    }
    for mod in ("sentence_transformers", "torch"):
        try:
            summary["versions"][mod] = getattr(__import__(mod), "__version__", "?")
        except Exception:  # noqa: BLE001
            summary["versions"][mod] = "not installed"
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2))

    print("\n" + "=" * 70)
    print("MISCLASSIFICATIONS")
    for name, pred in (("NLP classifier", nlp_pred), ("Regex baseline (A)", regexA_pred),
                       ("Regex + abbreviation (B)", regexB_pred)):
        wrong = [(paths[i], true[i], pred[i]) for i in range(50) if pred[i] != true[i]]
        print(f"\n{name}: {len(wrong)} wrong")
        for path, t, p in wrong:
            print(f"  {path:30s} true={t:8s} pred={p}")

    print(f"\nwrote {RESULTS_CSV.relative_to(ROOT)} and {SUMMARY_JSON.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
