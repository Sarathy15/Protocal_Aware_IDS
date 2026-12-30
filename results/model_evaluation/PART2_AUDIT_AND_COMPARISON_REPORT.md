# Part 2 Audit, Hyperparameter Tuning, Calibration, XAI & Zeek Compatibility Report

All values below are reproduced from actual execution on the official **UNSW-NB15** dataset (`UNSW_NB15_training-set.csv`: 175,341 rows; `UNSW_NB15_testing-set.csv`: 82,332 rows). Baseline v1.0.0 artifacts remain safely preserved at `backend/models_storage/baseline_v1_backup/`.

---

## 1. Critical Audit Discoveries

1. **Exact Argus `sload`/`dload` Formula Fix**
   - Naive `8 * sbytes / dur`: median relative error **33.33%** (only **8.93%** within 2%).
   - Verified Argus `8 * sbytes * (spkts - 1) / (spkts * dur)`: median relative error **0.0000** (**100.0%** within 2%).
   - Verified Argus `8 * dbytes * (dpkts - 1) / (dpkts * dur)`: median relative error **0.000161** (**100.0%** within 2%).
   - Verified `rate`: `(spkts + dpkts - 1) / dur` has **0.0000** median relative error (**100.0%** within 5%).
   - Updating `feature_mapper.py`, `protocol_constraints.py`, `feature_mapping.yaml`, and `constraint_rules.yaml` eliminated all 14/14 false `DEP_002` rejections observed on 200 real UNSW-NB15 rows.

2. **Train/Test Hygiene & Overlap Audit**
   - Baseline v1.0.0 passed `eval_set=[(X_test, y_test)]` to `XGBClassifier.fit()` (fixed to strict inner 80/20 Train/Validation split from `UNSW_NB15_training-set.csv`).
   - 13-feature deduplication removed **92,695 / 175,341 (52.9%)** rows and shifted the training attack prior from **68.06%** → **49.96%**.
   - **281 label conflicts** exist among identical 13-feature tuples in training (irreducible ambiguity on flow-only data).
   - **34,618 / 82,332 (42.0%)** official test rows share an exact 13-feature key with training. In Baseline v1.0.0:
     - Overlapping test subset: Accuracy **93.66%**, Recall **99.36%**, FPR **23.74%**.
     - Non-overlapping (unseen) test subset: Accuracy **81.73%**, Recall **95.42%**, FPR **27.54%**.

3. **SHAP Additivity & LIME Collision Audit**
   - SHAP `TreeExplainer` margin additivity passed: max abs error `1.43e-6` (`<< 1e-4`).
   - LIME base-feature substring collision check passed: `0` collisions.

4. **Zeek Payload-Byte vs. Argus Wire-Byte Caveat**
   - A benign Zeek DNS flow (`Czeek2`, `10.0.0.5 -> 8.8.8.8:53`) was predicted `Attack (0.9968)` because Zeek `orig_bytes` counts **payload bytes only** while UNSW-NB15 Argus counts IP/UDP/TCP headers, and UNSW-NB15 contains ~40,000 short UDP/DNS Generic attack flows.
   - Standard Zeek `conn.log` is **compatible** with the 13-feature flow model, and explicitly **incompatible** (`UNSUPPORTED`) with a full UNSW-NB15 model requiring `sttl, dttl, swin, dwin, tcprtt`.

---

## 2. Controlled Model Comparison (Official UNSW-NB15 Held-Out Test, n = 82,332)

| Model Configuration | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | Brier | ECE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline v1.0.0** (dedup 13-feat, `thr=0.50`) | `0.8675` | `0.8178` | `0.9769` | `0.8903` | `0.9786` | `0.2666` | `0.0791` | `0.0871` |
| **M1** (full prior, same params, `thr=0.50`) | `0.8679` | `0.8171` | `0.9791` | `0.8908` | `0.9803` | `0.2684` | `0.0801` | `0.0885` |
| **M2 Tuned Flow-13** (`cfg_d6_lr06`, `thr=0.50`) | `0.8701` | `0.8212` | `0.9767` | `0.8922` | `0.9801` | `0.2605` | `0.0790` | `0.0857` |
| **Promoted v2.0.0** (`cfg_d6_lr06`, val-selected `thr=0.54`) | **`0.8815`** | **`0.8404`** | `0.9687` | **`0.9000`** | **`0.9801`** | **`0.2254`** | **`0.0790`** | **`0.0857`** |
| **Ref Full-42** (NOT live-Zeek compatible) | `0.8763` | `0.8243` | `0.9854` | `0.8977` | `0.9848` | `0.2574` | `0.0805` | `0.0922` |

---

## 3. Probability Calibration (Fit Strictly on Validation Split)

| Method | Test Brier Score | Test ECE | Note |
| --- | ---: | ---: | --- |
| Raw XGBoost (M2) | `0.0790` | `0.0857` | Val ECE was `0.0028` — gap driven by train→test prior shift (68.1% → 55.1%). |
| Platt Scaling (Sigmoid) | `0.0790` | `0.0853` | Marginal `-0.0004` ECE gain; saved optionally as `calibrator_platt.joblib`. |
| Isotonic Regression | `0.0793` | `0.0855` | Slightly worse Brier score than raw. |

---

## 4. Attribution Verification & Configuration A / B / C Overhead

Evaluated across 12 diverse held-out UNSW-NB15 flows (`4 Normal, 2 Generic, 2 Exploits, 2 Fuzzers, 1 DoS, 1 Reconnaissance`):
- **Outcomes**: `3 VERIFIED (25%)`, `9 PARTIALLY VERIFIED (75%)`, `0 UNVERIFIED (0%)`
- **Mean SHAP–LIME Top-5 Overlap**: `41.67%` | **Mean Spearman ρ**: `0.2035`
- **Mean Directional Consistency**: `47.92%`
- **Mean Perturbation Stability**: `91.29%`
- **Runtime Overhead**:
  - Config A (XGBoost only): **`16.63 ms` / record**
  - Config B (+ SHAP + LIME): **`97.64 ms` / record**
  - Config C (+ Protocol-Aware Verification, 24 trials): **`760.68 ms` / record** (suitable for alert triage, not inline packet blocking)

---

## 5. Saved Artifacts & Plots
- Active v2.0.0: `backend/models_storage/` (`xgboost_ids.joblib`, `preprocessor.joblib`, `calibrator_platt.joblib`, `background_sample.npy`, `feature_names.json`, `feature_mapping.json`, `model_metadata.json`)
- Preserved Baseline v1.0.0: `backend/models_storage/baseline_v1_backup/`
- EDA & Comparison Charts:
  - `results/dataset_analysis/class_and_attack_distribution.png`
  - `results/dataset_analysis/correlation_heatmap.png`
  - `results/dataset_analysis/baseline_category_recall.png`
  - `results/model_evaluation/roc_pr_comparison.png`
  - `results/model_evaluation/confusion_matrix_comparison.png`
  - `results/reliability_results/calibration_comparison.png`
  - `results/explanation_results/m2_global_shap.png`
- Notebooks: `notebooks/01_Dataset_Exploration.ipynb` … `notebooks/14_Reliability_Assessment.ipynb`

