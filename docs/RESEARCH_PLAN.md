# TERRASCAN research plan

## Hypothesis
A temporal, relationship-aware and evidence-provenance model can improve the precision and usefulness of cyber exposure prioritisation compared with static vulnerability ranking.

## Experiment 1: temporal change detection
Compare simple snapshot diffs with temporal features. Evaluate precision, recall, F1, alert volume and analyst-confirmed relevance.

## Experiment 2: relationship-aware prioritisation
Compare CVSS-only, EPSS-only, combined static baselines and contextual graph-based ranking. Evaluate Precision@K, Recall@K, NDCG and time-to-triage.

## Experiment 3: explainability
Measure evidence completeness, explanation correctness, analyst agreement and reproducibility.

## Data requirements
Use public vulnerability feeds and assets with explicit permission. Labels must be independently verified. Do not treat KEV presence as proof that a customer asset is affected or compromised.

## Scientific safeguards
Avoid data leakage across time, document missingness, report class imbalance, calibrate probabilities before calling outputs probabilities, and publish limitations.

## Experiment 4: temporal relationship propagation
Compare a current-edge-only baseline with the time-valid propagation engine. Freeze an `as_of` timestamp for each evaluation, independently validate relationship validity intervals, and measure Precision@K, analyst agreement, stability under edge-confidence perturbation, and false-priority rate. Ablate confidence threshold and hop decay. Report graph coverage and the proportion of scores supported by paths with traceable evidence. Do not interpret contextual scores as probabilities.
