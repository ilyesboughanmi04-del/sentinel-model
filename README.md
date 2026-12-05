# Sentinel: model and API

ML training, the FastAPI inference service (Railway) and the Supabase database definitions for
the Sentinel web threat detection project.

| Path | Contents |
|---|---|
| `sentinel_features/` | Shared feature extraction (schema f1) used by **both** training and the API |
| `ml-training/` | CSIC 2010 loader, `train.py`, `benchmark.py`, notebook, reports ([README](ml-training/README.md)) |
| `backend/` | FastAPI service, model artifacts, tests |
| `database/` | Supabase schema, functions, RLS policies ([README](database/README.md)) |
| `docs/` | [API](docs/api.md), [model card](docs/model-card.md), [deployment](docs/deployment.md), [testing and validation](docs/testing.md) |
| `e2e/` | Live end-to-end test against the deployed system, fail-open test, reports |
| `Dockerfile`, `railway.json` | Railway build (repository root is the build context) |

## Tests

```bash
python -m pytest tests            # features and artifacts
cd backend && python -m pytest    # API
```

End-to-end tests and their latest results: [docs/testing.md](docs/testing.md).
