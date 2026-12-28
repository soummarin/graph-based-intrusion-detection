# Limitations

## Evidence

* **One attacker, one victim, one laboratory network.** No protocol holds out hosts. Results may not transfer to another network, and this was not tested.
* **Three of eight CIC-IDS2017 files.** Brute force, botnet, infiltration, Heartbleed and the Wednesday DoS attacks are not evaluated. The code supports them; nothing is claimed about them.
* **CSE-CIC-IDS2018 is not included.**
* The original CSVs have documented labelling and flow-construction errors, which are not corrected.
* The port scan has 1,841 distinct records. Its flows are not independent samples.
* Three seeds per setting, one split per temporal and unseen condition, no significance tests.
* The combined anomaly rule was changed after seeing test results.

## Models

* **Thresholds do not transfer to new attack families.** GNNs rank an unseen port scan well but miss most of it at the chosen threshold.
* The GNNs depend partly on traffic coming from one address, and lose accuracy when it is distributed.
* XGBoost with graph features relies on absolute flow counts. It misses most attacks in the demo file, whose DDoS part is a partial minute. The test suite records this as an expected failure.
* Low-volume attacks such as SQL injection leave no trace in the graph and are mostly missed by GraphSAGE.
* Calibrated probabilities hold for later traffic from the same campaign only.
* Windows are independent. Slow attacks across many minutes are not modelled.

## Explanations

* They describe the model, not the cause of the traffic.
* The deletion test fails for GraphSAGE on port scans and for GAT on DDoS and port scans. The interface reports the result for each flow.
* Neighbourhoods above 1,500 flows are sampled.

## Application

* **Traffic replay is a simulation** of stored files. There is no live capture.
* Uploads must use the CICFlowMeter column layout.
* PostgreSQL keeps at most 5,000 flagged flows per run; the rest is in the parquet file.
* Rate limits are per process, and there is no account recovery or single sign-on.
* Explanations are computed during the request, which takes seconds for large minutes.
* The Docker image and the CI workflow were written but **not run**: Docker Hub was not reachable from the build machine.
* It has not had an external security review. Do not expose it to the internet as it is.
