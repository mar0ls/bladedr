# Risk model artifact

The production risk scorer is fitted in-process from analyst verdicts plus the
optional lab dataset. `GET /api/v1/risk/model` (admin-only) and
`bladectl risk model export` serialise that fitted Naive Bayes model:

```sh
bladectl risk model export --out risk-model.json
```

The file is written mode `0600`. It is an **artifact of one deployment**, not a
default model: the counts encode which rules and shapes this fleet labelled. Do
not publish it as a public pre-trained model or bake it into an image.

## What it contains

| field | meaning |
|---|---|
| `format`, `version` | `bladedr-risk-model`, schema version 1 |
| `feature_schema` | extractor version; weights are meaningless across schemas |
| `model`, `prior`, `scoring` | `multinomial_naive_bayes`, flat prior, scoring description |
| `alpha` | Laplace smoothing |
| `trained` | whether both classes were present |
| `class_docs`, `class_features` | documents and total feature occurrences per class |
| `feature_counts` | per-class count for every feature token |
| `vocab` | number of known tokens |
| `prod_labeled`, `lab_labeled`, `lab_positives`, `lab_negatives` | training-set provenance, counted before augmentation |
| `augmented` | true when `BLADEDR_RISK_AUGMENT` is on: `class_docs`, `class_features` and `feature_counts` then include synthetic rows and exceed the provenance counts |
| `exported_at` | when the artifact was written |

It contains no observations, host evidence or analyst notes. The feature tokens
themselves are structural (`rule:`, `path:`, `shape:`, …), and the counts still
reveal which rules and shapes were triaged.

## Scoring

For a known feature `f`:

```
log P(f | true_positive) = log(count_pos[f] + alpha) - log(class_features_pos + alpha * vocab)
log P(f | false_positive) = log(count_neg[f] + alpha) - log(class_features_neg + alpha * vocab)
score = sigmoid(sum(log P(f|pos) - log P(f|neg)) over known features)
```

Unseen features contribute nothing. The class prior is flat by design, so a
finding with no known evidence scores 0.5. This is the same contract as
`internal/risk.Model.Score`.

## Loading

The server does not load artifacts back automatically; training stays
per-deployment. The file is for archival, offline scoring and reproducing a
report, not for shipping a fleet-agnostic model. If `Features()` changes, bump
`FeatureSchema` and treat old artifacts as a different schema.

## Related

- [Offline benchmark](risk-benchmark.md) evaluates alternative scorers on the
  labelled corpus, not on this artifact.
- [Validation](ml-validation.md) explains why lab-only numbers are not fleet
  trust.
