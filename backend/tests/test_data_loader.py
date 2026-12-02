from pathlib import Path
import pytest

from app.ids.data_loader import load_traffic_csv, save_traffic_csv
from app.ids.traffic_generator import generate_synthetic_traffic


def test_save_and_load_csv_roundtrip(tmp_path: Path) -> None:
    records = generate_synthetic_traffic(num_records=15, seed=10)
    csv_path = tmp_path / "sample.csv"

    saved_path = save_traffic_csv(records, csv_path)
    assert saved_path.exists()

    df = load_traffic_csv(saved_path)
    assert len(df) == 15
    assert "flow_id" in df.columns
    assert "ground_truth_label" in df.columns


def test_load_csv_missing_required_columns_raises(tmp_path: Path) -> None:
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("flow_id,protocol\nflow-1,TCP\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Missing required column"):
        load_traffic_csv(bad_csv)
