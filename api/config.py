import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = Path(os.environ.get("DETECTOR_MODELS_DIR", PROJECT_ROOT / "models"))
API_KEY = os.environ.get("DETECTOR_API_KEY", "").strip()

ALLOWED_MODELS = frozenset(
    {
        "best_estim_gradient_boosting.pkl",
        "best_estim_knn.pkl",
        "best_estim_logreg_l1.pkl",
        "best_isolation_forest.pkl",
        "best_mlp.pkl",
        "best_random_forest.pkl",
    }
)
