# ml-training

Training and evaluation for the Sentinel detector. Full results are in
[docs/model-card.md](../docs/model-card.md).

## Setup

```bash
python -m venv .venv
.venv/Scripts/pip install -r ml-training/requirements.txt   # Windows
```

## Data

The CSIC 2010 HTTP dataset is **not committed**. Put the three original files in
`ml-training/data/raw/csic2010/` and check them against `SHA256SUMS`:

| File | Requests |
|---|---|
| normalTrafficTraining.txt | 36,000 normal |
| normalTrafficTest.txt | 36,000 normal |
| anomalousTrafficTest.txt | 25,065 anomalous |

Source: CSIC (Spanish National Research Council) HTTP DATASET CSIC 2010. Copy used here:
github.com/msudol/Web-Application-Attack-Datasets (`OriginalDataSets/csic_2010`).

`data/minishop_controlled.csv` is our own controlled set of MiniShop requests with known labels.

## Run

```bash
python ml-training/src/train.py            # from the repository root
python -m pytest tests                     # feature and artifact tests
```

Outputs:
- `backend/artifacts/model.joblib`, `backend/artifacts/model_meta.json`: deployed by the API
- `ml-training/reports/`: model comparison, metrics, plots, controlled-set results

The notebook `notebooks/01_explore_and_train.ipynb` documents the data inspection and runs the same pipeline.
