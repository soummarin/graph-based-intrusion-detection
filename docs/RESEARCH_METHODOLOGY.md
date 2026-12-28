# Research methodology

**Question.** Can graph-based machine learning detect malicious network behaviour more effectively than conventional tabular machine learning, particularly when relationships and communication patterns contain useful information?

## Design

| Choice | Reason |
|---|---|
| Unit: one flow (one edge) | the same prediction task for tabular and graph models |
| Assignment unit: one whole minute | no graph is shared between partitions |
| Same rows trained and scored for every model | differences come from the model, not the data |
| Threshold chosen on validation data by F1 | no test information; also shows whether thresholds transfer |
| Early stopping on validation log-loss for all binary models | PR-AUC saturated within a few steps and left XGBoost undertrained, which would have favoured the GNNs |
| Three seeds, mean and range | no significance claim is made |

## Test conditions

1. **Random minutes.** 60/20/20 of minutes, stratified by capture and attack presence. Optimistic.
2. **Later in time.** Within each capture, train before validation before test, with one purged minute at each cut. The cuts follow the attack timeline so that each part contains attacks.
3. **Unseen family** (three variants). Every capture with the family is held out. Training uses the other captures.

## Leakage controls

* Preprocessing is fitted on training rows only. A test corrupts all other rows and checks that nothing changes.
* An evaluation flow is not scored if a near-duplicate (equal after rounding to two significant digits) exists in training or validation. Such flows remain in the graph, because a deployed system would see them.
* Addresses, ports, timestamps and flow IDs are not model inputs. The port is reduced to three classes.
* `check_split` runs before every experiment and stops it on any violation. The test suite confirms that it rejects a flow-level split.

## Controls against wrong conclusions

| Control | What it rules out |
|---|---|
| Attacker-address rule | mistaking a dataset shortcut for detection ability |
| XGBoost and MLP with graph features | crediting message passing for what aggregates already provide |
| Address-splitting test (1 to 256 attacker addresses) | mistaking "recognises this attacker" for "recognises attacks". Modified data, clearly labelled |
| Deletion test for explanations | showing explanations that are no better than chance |

## Decisions changed during the study

* Early stopping changed from PR-AUC to log-loss for all models, and everything was rerun.
* The clean anomaly reference first included benign flows from attacked minutes. Their nodes carry attack-inflated degrees, so the detector never raised an alert. It now uses attack-free training minutes only.
* The combined anomaly flag changed from "two of three" to "structure, or both flow detectors". This was decided after seeing test results, so the combined flag is exploratory.

## Metrics

Accuracy, precision, recall, macro and weighted F1, ROC-AUC, PR-AUC, confusion matrix, per-family recall, FPR, FNR, recall at 0.1% FPR, Brier score, calibration error, training time and latency. PR-AUC and macro F1 are the headline values, because accuracy hides failures on rare families.
