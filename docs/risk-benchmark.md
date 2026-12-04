# Offline risk-model benchmark

`/risk/stats` validates the scorer that ships in the server. This is the escape
hatch for everything else: export the labelled rows once and try another scorer —
including a pretrained tabular model — without changing the Go binary.

```sh
bladectl risk export --out risk-export.jsonl
python3 scripts/risk_benchmark.py risk-export.jsonl
python3 scripts/risk_benchmark.py risk-export.jsonl --models naive_bayes,logreg,forest,tabpfn
```

Use `bladectl risk export --redact --out risk-export-redacted.jsonl` before
sharing a file. It replaces `id`, `rule_id`, `group` and the `rule:` feature
token with HMACs under a random key generated for that export and then
discarded, and blanks `host_id`, `title`, `category` and `mitre`. Grouping and
the per-rule baseline still work inside one file; two redacted exports cannot be
joined on those values. Redaction is not anonymity: labels, `severity`, `score`,
`source` and the structural shape tokens remain, and a distinctive combination of
them can still suggest which rule fired.

The export is an **admin** action: it is a bulk dump of analyst decisions and
host/scan identifiers. `bladectl` writes it mode `0600`. It contains the
production feature tokens and no raw evidence.

## Export format

One JSON object per line:

| field | meaning |
|---|---|
| `id`, `label` | observation id and `true_positive`/`false_positive` |
| `verdict_blind` | true when the verdict was recorded without the model priority on screen (see [validation](ml-validation.md)) |
| `rule_id`, `title`, `category`, `severity`, `score`, `mitre` | rule metadata stored with the finding (see redaction above) |
| `source`, `host_id` | where the finding came from |
| `group` | the validation group Evaluate uses: `host:<id>` for fleet rows, `lab:<technique>` for lab rows, `row:<id>` otherwise |
| `features` | exactly `risk.Features()` — the structural vector, never literal paths/names |

Unassessed (`verdict=unknown`) rows are excluded. The export combines production
triage with `BLADEDR_RISK_DATASET` lab rows, the same set `/risk/stats` uses.

## What the script does

- Builds a binary feature matrix from `features`.
- Reproduces the grouped split: all findings from one host, or all variants of
  one lab technique, stay on one side of the fold. It is the same policy as
  `internal/risk`, not the same code; compare direction, not decimals.
- Repeats the split with fixed seeds and reports mean ROC AUC, balanced accuracy
  and Brier score. The `static` row's Brier treats `score/100` as a probability;
  it is not calibrated, so read its AUC/balanced accuracy instead.
- `--ablate-prefix rule:` withholds the rule-identity token, so the table answers
  whether the instance features alone separate the classes.
- `--leave-one-rule-out` trains without each held-out rule and pools the
  predictions, which is the only view that cannot be satisfied by a rule lookup.
  Combine it with `--ablate-prefix rule:` for the cleanest unseen-rule figure;
  without the ablation, other rules' tokens can still influence the fit.
- Always available with **numpy**: `static` (the rule's static score),
  `rule_prior` (smoothed per-rule label frequency from the training fold),
  `naive_bayes` (the production model family, same features and flat prior), and
  `logreg` (class-weighted L2 logistic regression, the same contract as the Go
  challenger).
- Optional: `forest` needs `scikit-learn`; `tabpfn` needs the `tabpfn` package
  and downloads its pretrained weights. Missing packages are reported, not
  silently skipped.

For the unseen-rule view:

```sh
python3 scripts/risk_benchmark.py risk-export.jsonl \
  --ablate-prefix rule: --leave-one-rule-out
```

## Using a Hugging Face model

TabPFN is the pretrained model this script wires in, because it is the one class
of HF model that can take a small tabular matrix of the shape this project has.
It is optional and its licence is its own — check it before relying on a result.

Text models (`SecBERT`, `SecureBERT`, sentence-transformer embeddings) are **not**
wired in. They operate on rule titles/descriptions, not on the structural
feature vector, so they answer a different question: whether similar rules have
similar label rates. The export includes `rule_id`, `title`, `category`,
`severity` and `mitre` so that experiment can be built offline; it is not a
substitute for the scorer, and it should not be put in the server's scoring path
without its own validation.

## What it does not prove

A benchmark on a lab-only export is still a lab-only result. The script prints
the source mix and warns when every row is `lab`. `/risk/stats` remains the
authority for whether a deployment's labels are sufficient; the export is for
testing ideas, not for promoting one.
