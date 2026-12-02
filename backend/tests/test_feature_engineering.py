import pandas as pd

from app.ids.feature_engineering import (
    FEATURE_COLUMNS,
    extract_features,
    split_features_and_labels,
)
from app.ids.preprocessing import preprocess_traffic
from app.ids.traffic_generator import generate_synthetic_traffic


def test_feature_extraction_and_zero_duration_handling() -> None:
    records = generate_synthetic_traffic(num_records=5, seed=21)
    records[0]["duration"] = 0.0
    df = preprocess_traffic(pd.DataFrame(records))

    features = extract_features(df)
    assert list(features.columns) == FEATURE_COLUMNS
    assert features.loc[0, "packets_per_second"] == 0.0
    assert features.loc[0, "bytes_per_second"] == 0.0
    assert "ground_truth_label" not in features.columns


def test_ground_truth_labels_separated_from_features() -> None:
    df = preprocess_traffic(pd.DataFrame(generate_synthetic_traffic(num_records=10, seed=3)))
    features, labels = split_features_and_labels(df)
    assert "ground_truth_label" not in features.columns
    assert len(features) == len(labels) == 10
