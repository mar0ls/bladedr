#!/usr/bin/env python3
"""Offline benchmark for bladedr's risk model.

Reads the JSONL produced by `bladectl risk export` and evaluates alternative
scorers on the same labelled rows, features and validation groups that
/risk/stats uses. Nothing here runs in production; the point is to test an idea
(including a pretrained tabular model) without touching the Go scorer.

    bladectl risk export --out risk-export.jsonl
    python3 scripts/risk_benchmark.py risk-export.jsonl
    python3 scripts/risk_benchmark.py risk-export.jsonl --models logreg,forest
    python3 scripts/risk_benchmark.py risk-export.jsonl --models tabpfn

Requires numpy. Optional: scikit-learn for the random-forest baseline, and the
`tabpfn` package for the pretrained tabular model. TabPFN's weights and licence
are its own; check them before relying on a result.

What this does and does not prove:
- The grouped split (by host or lab technique) mirrors internal/risk. Folds and
  metrics are not byte-identical to Go, so compare direction, not decimals.
- A lab-only export is not an acceptance result. /risk/stats already refuses to
  trust one; this script prints the source mix as a reminder.
- Features are structural only. The export deliberately omits raw evidence.
"""

import argparse
import json
import math
import random
import sys
from collections import Counter, defaultdict

try:
    import numpy as np
except ImportError:  # pragma: no cover - depends on the operator's environment
    sys.exit("risk_benchmark: numpy is required (python3 -m pip install numpy)")


def load_rows(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                sys.exit(f"{path}:{lineno}: {exc}")
            if row.get("label") not in ("true_positive", "false_positive"):
                continue
            if not row.get("features"):
                continue
            rows.append(row)
    return rows


def strip_features(rows, prefixes):
    """Drop tokens carrying any prefix; the same ablation Go's EvaluateWithout runs."""
    if not prefixes:
        return rows
    out = []
    for row in rows:
        copy = dict(row)
        copy["features"] = [
            token for token in row["features"]
            if not any(token.startswith(prefix) for prefix in prefixes)
        ]
        out.append(copy)
    return out


def build_matrix(rows):
    vocab = sorted({token for row in rows for token in row["features"]})
    index = {token: i for i, token in enumerate(vocab)}
    x = np.zeros((len(rows), len(vocab)), dtype=np.float32)
    for i, row in enumerate(rows):
        for token in row["features"]:
            x[i, index[token]] = 1.0
    y = np.array([1 if row["label"] == "true_positive" else 0 for row in rows], dtype=np.int8)
    return x, y, len(vocab)


def grouped_folds(rows, folds, seed):
    """Assign whole groups to folds, balancing class counts like the Go split."""
    groups = defaultdict(list)
    for i, row in enumerate(rows):
        groups[row.get("group") or f"row:{i}"].append(i)
    keys = sorted(groups)
    random.Random(seed).shuffle(keys)

    counts = {}
    for key in keys:
        c = [0, 0]  # [negative, positive]
        for i in groups[key]:
            c[0 if rows[i]["label"] == "false_positive" else 1] += 1
        counts[key] = c

    usable = min(
        folds,
        sum(1 for key in keys if counts[key][1] > 0),
        sum(1 for key in keys if counts[key][0] > 0),
    )
    if usable < 2:
        return None

    loads = [[0, 0] for _ in range(usable)]
    fold_of = [0] * len(rows)
    for key in keys:
        c = counts[key]
        best = min(range(usable), key=lambda f: c[0] * loads[f][0] + c[1] * loads[f][1])
        for i in groups[key]:
            fold_of[i] = best
            loads[best][0 if rows[i]["label"] == "false_positive" else 1] += 1
    return fold_of, usable


def roc_auc(y, p):
    order = np.argsort(p, kind="stable")
    ranks = np.empty(len(p), dtype=float)
    i = 0
    while i < len(order):
        j = i + 1
        while j < len(order) and p[order[j]] == p[order[i]]:
            j += 1
        ranks[order[i:j]] = (i + 1 + j) / 2.0
        i = j
    pos = y == 1
    npos, nneg = int(pos.sum()), int((~pos).sum())
    if npos == 0 or nneg == 0:
        return 0.0
    return (ranks[pos].sum() - npos * (npos + 1) / 2.0) / (npos * nneg)


def balanced_accuracy(y, p):
    pred = p >= 0.5
    pos, neg = y == 1, y == 0
    recalls = []
    if pos.any():
        recalls.append(pred[pos].sum() / pos.sum())
    if neg.any():
        recalls.append((~pred[neg]).sum() / neg.sum())
    return float(sum(recalls) / len(recalls))


def brier(y, p):
    return float(np.mean((p - y) ** 2))


def metrics(y, p):
    return roc_auc(y, p), balanced_accuracy(y, p), brier(y, p)


def sigmoid(z):
    out = np.empty_like(z)
    pos = z >= 0
    out[pos] = 1.0 / (1.0 + np.exp(-z[pos]))
    ez = np.exp(z[~pos])
    out[~pos] = ez / (1.0 + ez)
    return out


def fit_logreg(x, y, iterations=300, lr=0.5, l2=1e-3):
    """Class-weighted L2 logistic regression, the same loss as the Go model."""
    n, vocab = x.shape
    weights = np.zeros(vocab, dtype=np.float64)
    accum = np.zeros(vocab, dtype=np.float64)
    bias, bias_accum = 0.0, 0.0
    pos, neg = int(y.sum()), int(len(y) - y.sum())
    if pos == 0 or neg == 0:
        raise ValueError("training fold needs both classes")
    sample = np.where(y == 1, 0.5 / pos, 0.5 / neg).astype(np.float64)
    for _ in range(iterations):
        p = sigmoid(x @ weights + bias)
        g = sample * (p - y)
        grad = x.T @ g + l2 * weights
        grad_bias = float(g.sum())
        accum += grad * grad
        weights -= lr * grad / (np.sqrt(accum) + 1e-8)
        bias_accum += grad_bias * grad_bias
        bias -= lr * grad_bias / (math.sqrt(bias_accum) + 1e-8)
    return weights, bias


def predict_logreg(model, x):
    weights, bias = model
    return sigmoid(x @ weights + bias)


def fit_naive_bayes(x, y, alpha=1.0):
    """Multinomial Naive Bayes with a flat prior, mirroring internal/risk."""
    pos = y == 1
    neg = ~pos
    if not pos.any() or not neg.any():
        raise ValueError("training fold needs both classes")
    pos_counts = x[pos].sum(axis=0, dtype=np.float64)
    neg_counts = x[neg].sum(axis=0, dtype=np.float64)
    vocab = x.shape[1]
    log_pos = np.log(pos_counts + alpha) - math.log(pos_counts.sum() + alpha * vocab)
    log_neg = np.log(neg_counts + alpha) - math.log(neg_counts.sum() + alpha * vocab)
    return log_pos - log_neg


def predict_naive_bayes(model, x):
    # Unseen features are absent from the matrix and contribute nothing, as in Go.
    return sigmoid(x @ model)


def rule_prior(train_rows, test_rows):
    counts = defaultdict(lambda: [0, 0])
    for row in train_rows:
        counts[row["rule_id"]][0 if row["label"] == "false_positive" else 1] += 1
    out = []
    for row in test_rows:
        neg, pos = counts[row["rule_id"]]
        out.append((pos + 1.0) / (pos + neg + 2.0))
    return np.array(out, dtype=np.float64)


def static_score(test_rows):
    return np.array([row.get("score", 0) / 100.0 for row in test_rows], dtype=np.float64)


MODELS = ("static", "rule_prior", "naive_bayes", "logreg", "forest", "tabpfn")


def make_model(name):
    """Returns fit(Xtr, ytr, rows_tr, Xte, rows_te) -> probabilities."""
    if name == "logreg":
        return lambda xtr, ytr, rtr, xte, rte: predict_logreg(fit_logreg(xtr, ytr), xte)
    if name == "naive_bayes":
        return lambda xtr, ytr, rtr, xte, rte: predict_naive_bayes(fit_naive_bayes(xtr, ytr), xte)
    if name == "static":
        return lambda xtr, ytr, rtr, xte, rte: static_score(rte)
    if name == "rule_prior":
        return lambda xtr, ytr, rtr, xte, rte: rule_prior(rtr, rte)
    if name == "forest":
        try:
            from sklearn.ensemble import RandomForestClassifier
        except ImportError:
            raise RuntimeError("forest needs scikit-learn (python3 -m pip install scikit-learn)")
        def forest(xtr, ytr, rtr, xte, rte):
            clf = RandomForestClassifier(
                n_estimators=300, class_weight="balanced", random_state=0, n_jobs=1
            )
            clf.fit(xtr, ytr)
            return clf.predict_proba(xte)[:, 1]
        return forest
    if name == "tabpfn":
        try:
            from tabpfn import TabPFNClassifier
        except ImportError:
            raise RuntimeError("tabpfn needs the tabpfn package (python3 -m pip install tabpfn)")
        def tabpfn(xtr, ytr, rtr, xte, rte):
            try:
                clf = TabPFNClassifier(device="cpu", random_state=0)
            except TypeError:
                clf = TabPFNClassifier(device="cpu")
            clf.fit(xtr, ytr)
            return clf.predict_proba(xte)[:, 1]
        return tabpfn
    raise ValueError(f"unknown model {name!r}")


def evaluate_leave_one_group(rows, x, y, group_key, name):
    """Train without the held-out group, then pool every held-out prediction.

    For group_key=rule_id this answers the only question a lab set cannot: can the
    model rank a rule it has never seen? Rule identity cannot help there.
    """
    fit = make_model(name)
    group_of = [row.get(group_key) or f"row:{i}" for i, row in enumerate(rows)]
    groups = sorted(set(group_of))
    predictions, skipped = [], []
    for group in groups:
        train = [i for i, g in enumerate(group_of) if g != group]
        test = [i for i, g in enumerate(group_of) if g == group]
        if len(set(y[train])) < 2:
            skipped.append(group)
            continue
        try:
            probs = fit(x[train], y[train], [rows[i] for i in train], x[test], [rows[i] for i in test])
        except Exception as exc:  # optional model missing or a degenerate fold
            skipped.append(f"{group}: {exc}")
            continue
        predictions.extend((int(y[i]), float(p)) for i, p in zip(test, probs))
    if not predictions:
        return None, "no held-out group had both classes in training"
    yy = np.array([a for a, _ in predictions])
    pp = np.array([b for _, b in predictions])
    if len(set(yy)) < 2:
        return None, "held-out rows contain one class"
    note = f"{len(groups) - len(skipped)}/{len(groups)} groups held out"
    return (roc_auc(yy, pp), balanced_accuracy(yy, pp), brier(yy, pp)), note


def evaluate(rows, x, y, folds, repeats, name):
    fit = make_model(name)
    aucs, bals, briers = [], [], []
    for repeat in range(repeats):
        split = grouped_folds(rows, folds, seed=repeat + 1)
        if split is None:
            return None, "not enough independent groups of each class"
        fold_of, usable = split
        probs = np.zeros(len(rows), dtype=np.float64)
        for fold in range(usable):
            train = [i for i, f in enumerate(fold_of) if f != fold]
            test = [i for i, f in enumerate(fold_of) if f == fold]
            if len(set(y[train])) < 2:
                return None, f"fold {fold} has one class in training"
            probs[test] = fit(
                x[train], y[train], [rows[i] for i in train], x[test], [rows[i] for i in test]
            )
        auc, bal, br = metrics(y, probs)
        aucs.append(auc)
        bals.append(bal)
        briers.append(br)
    if not aucs:
        return None, "no completed folds"
    return (float(np.mean(aucs)), float(np.std(aucs)),
            float(np.mean(bals)), float(np.mean(briers))), ""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("export", help="JSONL from `bladectl risk export`")
    parser.add_argument("--folds", type=int, default=5, help="grouped folds per repeat (default 5)")
    parser.add_argument("--repeats", type=int, default=7, help="seeded repeats (default 7)")
    parser.add_argument("--models", default="static,rule_prior,naive_bayes,logreg",
                        help="comma-separated: static,rule_prior,naive_bayes,logreg,forest,tabpfn")
    parser.add_argument("--ablate-prefix", default="",
                        help="comma-separated feature prefixes to withhold (e.g. rule:)")
    parser.add_argument("--leave-one-rule-out", action="store_true",
                        help="also train without each held-out rule and pool the predictions")
    args = parser.parse_args()
    names = [name.strip() for name in args.models.split(",") if name.strip()]
    unknown = [name for name in names if name not in MODELS]
    if unknown or not names:
        parser.error(f"--models: unknown {', '.join(unknown) or '(empty)'}; choose from {', '.join(MODELS)}")

    rows = load_rows(args.export)
    if not rows:
        sys.exit("risk_benchmark: no labelled rows with features in the export")
    prefixes = [p.strip() for p in args.ablate_prefix.split(",") if p.strip()]
    rows = strip_features(rows, prefixes)
    x, y, vocab = build_matrix(rows)
    sources = Counter(row.get("source", "") for row in rows)
    pos, neg = int(y.sum()), int((y == 0).sum())
    groups = len({row.get("group") or row.get("id") for row in rows})
    print(f"rows={len(rows)} groups={groups} positives={pos} negatives={neg} features={vocab}")
    print("sources:", ", ".join(f"{k or '?'}={v}" for k, v in sorted(sources.items())))
    if prefixes:
        print("ablate:", ", ".join(prefixes))
    if set(sources) == {"lab"}:
        print("note: lab-only data is not an acceptance result; see docs/ml-validation.md")

    print(f"protocol: grouped {args.folds}-fold x {args.repeats} seeded repeats")
    print(f"{'model':<12} {'AUC':>7} {'±sd':>7} {'bal-acc':>8} {'Brier':>7}")
    for name in names:
        try:
            result, reason = evaluate(rows, x, y, args.folds, args.repeats, name)
        except RuntimeError as exc:
            print(f"{name:<12} unavailable: {exc}")
            continue
        if result is None:
            print(f"{name:<12} unavailable: {reason}")
            continue
        auc, auc_sd, bal, br = result
        print(f"{name:<12} {auc:7.3f} {auc_sd:7.3f} {bal:8.3f} {br:7.3f}")
    if args.leave_one_rule_out:
        print("\n== leave-one-rule-out (the held-out rule is never seen in training) ==")
        print(f"{'model':<12} {'AUC':>7} {'bal-acc':>8} {'Brier':>7}  note")
        for name in names:
            try:
                result, note = evaluate_leave_one_group(rows, x, y, "rule_id", name)
            except RuntimeError as exc:
                print(f"{name:<12} unavailable: {exc}")
                continue
            if result is None:
                print(f"{name:<12} unavailable: {note}")
                continue
            auc, bal, br = result
            print(f"{name:<12} {auc:7.3f} {bal:8.3f} {br:7.3f}  {note}")

    print("\nBrier for `static` treats score/100 as a probability; it is not")
    print("calibrated, so read AUC/bal-acc for that row. Compare direction with")
    print("/risk/stats, not decimals: the split and features are shared, the code is not.")


if __name__ == "__main__":
    main()
