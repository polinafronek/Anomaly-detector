from __future__ import annotations

import pickle
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import KNeighborsClassifier

FULL_COLUMNS: list[str] = [
    "saddr",
    "sport",
    "daddr",
    "dport",
    "protocol",
    "duration",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "bytes_per_second",
    "pkts_per_second",
    "spkts_per_second",
    "dpkts_per_second",
    "bytes",
    "TnBPSrcIP",
    "pkts",
    "TnP_PerProto",
    "TnP_Per_Dport",
    "TnP_Per_Sport",
    "AR_P_Proto_P_SrcIP",
    "AR_P_Proto_P_DstIP",
    "N_IN_Conn_P_DstIP",
    "N_IN_Conn_P_SrcIP",
    "AR_P_Proto_P_Sport",
    "AR_P_Proto_P_Dport",
    "mean",
    "max",
    "min",
    "std",
]


def load_model(model_path: Path) -> Any:
    with open(model_path, "rb") as f:
        return pickle.load(f)


def columns_for_model(model_name: str) -> list[str]:
    cols = list(FULL_COLUMNS)
    drop: set[str] = set()
    if model_name == "best_estim_logreg_l1.pkl":
        drop.update(
            {
                "N_IN_Conn_P_DstIP",
                "TnP_PerProto",
                "TnBPSrcIP",
                "max",
                "pkts",
                "spkts",
                "spkts_per_second",
            }
        )
    if model_name == "best_estim_knn.pkl":
        drop.update({"pkts", "spkts", "spkts_per_second", "TnBPSrcIP"})
    return [c for c in cols if c not in drop]


def features_to_matrix(features: dict[str, float], model_name: str) -> tuple[np.ndarray, list[str]]:
    cols = columns_for_model(model_name)
    row = [float(features[name]) for name in cols]
    return np.asarray([row], dtype=np.float64), cols


def _base_estimator(model: Any) -> Any:
    return model.best_estimator_ if hasattr(model, "best_estimator_") else model


def decode_prediction(model: Any, raw: int) -> tuple[str, int]:
    est = _base_estimator(model)
    if isinstance(est, IsolationForest):
        label = "Anomaly" if raw == -1 else "Normal"
        return label, raw
    label = "Anomaly" if raw == 0 else "Normal"
    return label, raw


def linear_explanation(model: Any, values: np.ndarray, names: list[str]) -> list[dict[str, Any]]:
    est = _base_estimator(model)
    if not hasattr(est, "coef_"):
        return []
    coef = np.asarray(est.coef_).ravel()
    if len(coef) != len(names):
        return []
    x = values.ravel()
    contrib = coef * x
    order = np.argsort(np.abs(contrib))[::-1][:10]
    return [{"feature": names[i], "score": float(contrib[i])} for i in order]


def tree_feature_signal(model: Any, values: np.ndarray, names: list[str]) -> list[dict[str, Any]]:
    est = _base_estimator(model)
    if not hasattr(est, "feature_importances_"):
        return []
    imp = np.asarray(est.feature_importances_)
    if len(imp) != len(names):
        return []
    x = np.abs(values.ravel())
    if x.max() > 0:
        x = x / x.max()
    signal = imp * x
    order = np.argsort(signal)[::-1][:10]
    return [{"feature": names[i], "score": float(signal[i])} for i in order]


def explanation_for_model(
    model: Any,
    model_name: str,
    values: np.ndarray,
    names: list[str],
) -> list[dict[str, Any]]:
    est = _base_estimator(model)
    if isinstance(est, IsolationForest):
        try:
            if getattr(est, "feature_names_in_", None) is not None:
                s = float(est.decision_function(pd.DataFrame(values, columns=names))[0])
            else:
                s = float(est.decision_function(values)[0])
        except Exception:
            return []
        return [{"feature": "isolation_score", "score": s}]
    if isinstance(est, KNeighborsClassifier):
        return []
    ex = linear_explanation(model, values, names)
    if ex:
        return ex
    return tree_feature_signal(model, values, names)


def predict_one(
    model: Any,
    model_name: str,
    features: dict[str, float],
    *,
    with_explain: bool,
) -> dict[str, Any]:
    x, names = features_to_matrix(features, model_name)
    frame = pd.DataFrame(x, columns=names)
    t0 = time.perf_counter()
    est = _base_estimator(model)
    if getattr(est, "feature_names_in_", None) is not None:
        raw_pred = model.predict(frame)[0]
    else:
        raw_pred = model.predict(x)[0]
    raw = int(raw_pred)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    label, _ = decode_prediction(model, raw)
    out: dict[str, Any] = {
        "pred": label,
        "raw_class": raw,
        "inference_time_ms": round(elapsed_ms, 3),
    }
    if with_explain:
        out["explanation"] = explanation_for_model(model, model_name, x, names)
    return out
