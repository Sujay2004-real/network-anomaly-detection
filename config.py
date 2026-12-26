"""Shared paths. Set CICIDS_DIR to use a dataset stored somewhere else."""
import os
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
DATA_DIR = PROJECT_DIR / "data"
MODEL_DIR = PROJECT_DIR / "models" / "saved_model"
DATASET_DIR = os.environ.get("CICIDS_DIR") or str(DATA_DIR / "cicids2017")
