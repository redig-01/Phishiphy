# Training & Evaluation Harness

Reproducible ML pipeline for **Phishiphy**: near-duplicate-safe stratified splitting, baseline training, DistilBERT fine-tuning, validation temperature calibration, dynamic INT8 ONNX export, and 4-way evaluation benchmarking.

## Setup

```powershell
cd harness
pip install -r requirements.txt
```

## Local data for training

The extension includes the deployed model. Running it or testing inference requires no training emails. The original email collections, generated splits, downloaded feeds, and training checkpoints stay outside Git.

To train on your own data, create `harness/training-data/` with the six files expected by [split.py](src/split.py). Each file should contain a JSON array of objects with `subject` and `body` strings.

| Source | Legitimate | Phishing |
| --- | --- | --- |
| Human | `legitimate_human.json` | `phishing_human.json` |
| Generated | `legitimate_ai.json` | `phishing_ai.json` |
| Transactional | `legitimate_transactional.json` | `phishing_transactional.json` |

The [preparation scripts](../data-sets/tools/) document the original workflow. Use data you have permission to process. Running the pipeline replaces the deployed model, calibration, and domain filter. Rebuilding without the optional local feeds produces a smaller filter. The results below describe the original run.

## Run Full Pipeline

```powershell
python run_pipeline.py
```

Or run individual stages (executed in this order by `run_pipeline.py`):
- `python src/split.py` — TF-IDF (1–2 gram) cosine similarity (`>= 0.85`) clustering + stratified 70/15/15 split across 6 strata (`human`, `ai`, `transactional`).
- `python src/baseline.py` — TF-IDF + Logistic Regression baseline (`baseline.joblib`).
- `python src/model-trainer.py` — fine-tunes `distilbert-base-uncased` (4 epochs, `lr=3e-5`, `weight_decay=0.01`, `save_only_model=True`, best `eval_loss` checkpoint kept, seed 42, GPU auto-detected) and cleans up `temp_training/`.
- `python src/model-converter.py` — exports dynamic-batch ONNX, quantizes to INT8 (`64.22 MB`), removes intermediate FP32 `model.onnx`, and smoke-tests via `onnxruntime`.
- `python src/calibrate.py` — fits temperature scaling directly on quantized INT8 ONNX `val.json` logits (`targetFpr=0.015`), selects 3-tier thresholds, and writes `harness/calibration.json` and `extension/data/calibration.json`.
- `python src/fetch-threat-feed.py` — *(optional offline feed refresh)* downloads OpenPhish community feed + Phishing Army blocklist, removes official/ESP/shortener/bare shared-hosting roots, and writes `harness/data/threat-feed.txt` (gitignored).
- `python src/build-threat-bloom.py` — builds `extension/data/threat-bloom.json` from `rules.json` blacklist entries, strict Nazario brand-spoofing hosts, and optional `harness/data/threat-feed.txt` (`149,092` domains, `476,464` bytes, `0.01%` target FP rate, audited against 51 safe domains with `0` collisions).
- `python src/results.py` — evaluates Baseline, PyTorch Transformer, Quantized ONNX INT8, and Hybrid Rules+ONNX on `test.json`, reporting precision/recall/F1, confusion matrices, FPR/FNR, CPU latency p50/p95, and objective scorecard.

## Latest Run Output

### Split (`python src/split.py`)
```text
total: 5252 | train: 3683 | val: 794 | test: 775
clusters: {'totalClusters': 4131, 'largestCluster': 18, 'multiClusters': 416}
train strata: {'ai_0': 600, 'ai_1': 600, 'human_0': 601, 'human_1': 600, 'transactional_0': 668, 'transactional_1': 614}
val strata:   {'ai_0': 129, 'ai_1': 130, 'human_0': 129, 'human_1': 129, 'transactional_0': 143, 'transactional_1': 134}
test strata:  {'ai_0': 127, 'ai_1': 126, 'human_0': 126, 'human_1': 127, 'transactional_0': 141, 'transactional_1': 128}
val leaks:  {'prefixLeaks': 19, 'cosineLeaks': 0}
test leaks: {'prefixLeaks': 15, 'cosineLeaks': 0}
```

### Training (`python src/model-trainer.py`, RTX 3080)
- Epoch 1 `eval_loss`: `0.0792`
- Epoch 2 `eval_loss`: `0.0502` *(selected best)*
- Epoch 3 `eval_loss`: `0.0618`
- Epoch 4 `eval_loss`: `0.0544`
- `train_loss`: `0.0756`, `train_runtime`: `110.2 s`

### Calibration (`python src/calibrate.py`, quantized INT8 ONNX logits)
- Validation NLL: `0.0502 -> 0.0454`
- Validation Brier: `0.0127 -> 0.0121`
- Saved config: `temperature = 1.3074`, `suspiciousThreshold = 0.42`, `phishingThreshold = 0.57`, `maxLength = 256`

### Offline Threat Bloom (`python src/fetch-threat-feed.py` + `python src/build-threat-bloom.py`)
- `domains = 149,092` (`7` blacklist + `10` verified Nazario brand-spoofing hosts + `149,075` OpenPhish/Phishing Army entries)
- `bits = 2,858,112`, `hashes = 13`, `safe_collisions = 0`, `size = 476,464 bytes` (~465 KB)

### Evaluation (`python src/results.py`, `test.json`, `n=775`)
- Quantized ONNX model size: `64.22 MB`
- Quantized ONNX CPU latency (tokenize + infer): `p50 = 9.4 ms | p95 = 32.3 ms`

| Split | Model | Accuracy | FPR | FNR | Confusion Matrix |
| :--- | :--- | ---: | ---: | ---: | :--- |
| Human (`n=253`) | Baseline | 97.63% | 4.76% | 0.00% | TN=120 FP=6 FN=0 TP=127 |
| Human (`n=253`) | PyTorch Transformer | 98.81% | 2.38% | 0.00% | TN=123 FP=3 FN=0 TP=127 |
| Human (`n=253`) | Quantized ONNX INT8 | 98.81% | 2.38% | 0.00% | TN=123 FP=3 FN=0 TP=127 |
| Human (`n=253`) | Hybrid Rules+ONNX | 98.81% | 2.38% | 0.00% | TN=123 FP=3 FN=0 TP=127 |
| AI (`n=253`) | Baseline | 92.89% | 2.36% | 11.90% | TN=124 FP=3 FN=15 TP=111 |
| AI (`n=253`) | PyTorch Transformer | 96.84% | 1.57% | 4.76% | TN=125 FP=2 FN=6 TP=120 |
| AI (`n=253`) | Quantized ONNX INT8 | 96.84% | 1.57% | 4.76% | TN=125 FP=2 FN=6 TP=120 |
| AI (`n=253`) | Hybrid Rules+ONNX | 96.84% | 1.57% | 4.76% | TN=125 FP=2 FN=6 TP=120 |
| Transactional (`n=269`) | Baseline | 100.00% | 0.00% | 0.00% | TN=141 FP=0 FN=0 TP=128 |
| Transactional (`n=269`) | PyTorch Transformer | 100.00% | 0.00% | 0.00% | TN=141 FP=0 FN=0 TP=128 |
| Transactional (`n=269`) | Quantized ONNX INT8 | 100.00% | 0.00% | 0.00% | TN=141 FP=0 FN=0 TP=128 |
| Transactional (`n=269`) | Hybrid Rules+ONNX | 100.00% | 0.00% | 0.00% | TN=141 FP=0 FN=0 TP=128 |
| Overall (`n=775`) | Baseline | 96.90% | 2.28% | 3.94% | TN=385 FP=9 FN=15 TP=366 |
| Overall (`n=775`) | PyTorch Transformer | 98.58% | 1.27% | 1.57% | TN=389 FP=5 FN=6 TP=375 |
| Overall (`n=775`) | Quantized ONNX INT8 | 98.58% | 1.27% | 1.57% | TN=389 FP=5 FN=6 TP=375 |
| Overall (`n=775`) | Hybrid Rules+ONNX | 98.58% | 1.27% | 1.57% | TN=389 FP=5 FN=6 TP=375 |

### Objective Scorecard (Hybrid Deployed)
- Overall Accuracy >= 95%: `98.58%` (**PASS**)
- Overall FPR < 2%: `1.27%` (**PASS**)
- Overall FNR < 5%: `1.57%` (**PASS**)
- AI Phishing Recall >= 90%: `95.24%` (**PASS**)
- AI Legit FPR < 3%: `1.57%` (**PASS**)
- Transactional Recall >= 90%: `100.00%` (**PASS**)
- Transactional FPR < 3%: `0.00%` (**PASS**)
- CPU ONNX p95 < 500 ms: `32.3 ms` (**PASS**)

### Real-World Transactional & OOD Regression Probes (`python -m pytest -v -s`)
- Max TF-IDF cosine similarity vs. `train.json`: `0.778` (`< 0.80`)
- Legitimate transactional & OOD probes below `0.57`: **16/16** (`0.4%–9.6%`)
- Realistic phishing probes flagged `>= 0.57`: **8/8** (`95.7%–99.4%`)

## Tests

Run from `harness/`. The 24 inference probes use the bundled model. Only the separate check for overlap with the training set needs a local `training-data/train.json` and skips when that file is absent.

```powershell
python -m pytest -v
```
