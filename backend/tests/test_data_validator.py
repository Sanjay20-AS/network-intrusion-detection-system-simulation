import pandas as pd

from app.ids.data_validator import validate_traffic_dataframe
from app.ids.traffic_generator import generate_synthetic_traffic


def test_valid_synthetic_dataframe_passes_validation() -> None:
    df = pd.DataFrame(generate_synthetic_traffic(num_records=20, seed=99))
    result = validate_traffic_dataframe(df)
    assert result.is_valid is True
    assert result.valid_records == 20
    assert result.invalid_records == 0
    assert result.errors == []


def test_invalid_protocol_and_negative_values_reported() -> None:
    df = pd.DataFrame(generate_synthetic_traffic(num_records=3, seed=5))
    df.loc[0, "protocol"] = "INVALID_PROTO"
    df.loc[1, "bytes_sent"] = -100

    result = validate_traffic_dataframe(df)
    assert result.is_valid is False
    assert result.invalid_records == 2
    assert len(result.errors) == 2
