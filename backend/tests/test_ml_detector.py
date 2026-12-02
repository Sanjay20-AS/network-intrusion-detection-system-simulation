import builtins
import numpy as np
import pandas as pd
import pytest

from app.ids.feature_engineering import extract_features
from app.ids.ml_detector import MLConfig, run_ml_detection
from app.ids.preprocessing import preprocess_traffic
from app.ids.traffic_generator import generate_synthetic_traffic


def test_ml_disabled_by_default() -> None:
    df = preprocess_traffic(pd.DataFrame(generate_synthetic_traffic(num_records=20, seed=42)))
    features = extract_features(df)
    findings, status = run_ml_detection(df, features)
    assert findings == []
    assert status["enabled"] is False
    assert status["status"] == "disabled"


def test_ml_missing_sklearn_handled_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(name: str, *args, **kwargs):
        if name.startswith("sklearn"):
            raise ImportError("Simulated missing scikit-learn")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    df = preprocess_traffic(pd.DataFrame(generate_synthetic_traffic(num_records=20, seed=42)))
    features = extract_features(df)
    findings, status = run_ml_detection(df, features, MLConfig(enabled=True))
    assert findings == []
    assert status["status"] == "unavailable"


def test_ml_insufficient_samples_and_nan_inf_handling() -> None:
    df = preprocess_traffic(pd.DataFrame(generate_synthetic_traffic(num_records=5, seed=42)))
    features = extract_features(df)
    findings, status = run_ml_detection(df, features, MLConfig(enabled=True, min_samples=10))
    assert findings == []
    assert status["status"] in {"skipped_insufficient_data", "unavailable"}

    # NaN and inf values should not crash
    df_large = preprocess_traffic(pd.DataFrame(generate_synthetic_traffic(num_records=25, seed=42)))
    feat_large = extract_features(df_large)
    feat_large.iloc[0, 0] = np.nan
    feat_large.iloc[1, 1] = np.inf
    _, status_large = run_ml_detection(df_large, feat_large, MLConfig(enabled=True))
    assert status_large["status"] in {"executed", "unavailable"}


def test_ml_enabled_deterministic_and_label_independent() -> None:
    pytest.importorskip("sklearn")
    raw_df = pd.DataFrame(generate_synthetic_traffic(num_records=40, seed=42))
    df1 = preprocess_traffic(raw_df.drop(columns=["ground_truth_label"]))
    feat1 = extract_features(df1)

    cfg = MLConfig(enabled=True, contamination=0.1, random_state=42, min_samples=10)
    findings_a, status_a = run_ml_detection(df1, feat1, cfg)
    findings_b, status_b = run_ml_detection(df1, feat1, cfg)

    assert status_a["status"] == "executed"
    assert [f.to_dict() for f in findings_a] == [f.to_dict() for f in findings_b]
