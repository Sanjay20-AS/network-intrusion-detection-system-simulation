import pandas as pd

from app.ids.preprocessing import preprocess_traffic
from app.ids.traffic_generator import generate_synthetic_traffic


def test_preprocessing_normalizes_columns_timestamps_and_missing_values() -> None:
    records = generate_synthetic_traffic(num_records=5, seed=11)
    df = pd.DataFrame(records)
    df = df.rename(columns={"Protocol": "Protocol", "protocol": "Protocol"})
    df.loc[0, "bytes_received"] = None

    cleaned = preprocess_traffic(df)
    assert "protocol" in cleaned.columns
    assert pd.api.types.is_datetime64_any_dtype(cleaned["timestamp"])
    assert cleaned.loc[0, "bytes_received"] == 0
