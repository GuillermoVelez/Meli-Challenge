import os
from pathlib import Path

import joblib
import pandas as pd
from dotenv import load_dotenv

_IDS_DIR = Path(__file__).resolve().parent.parent  # ids/
_DEFAULT  = _IDS_DIR.parent / "modelo" / "artefactos"

# .env tiene los valores base (ruta Docker). .env.local los sobreescribe para desarrollo local.
load_dotenv(_IDS_DIR / ".env")
load_dotenv(_IDS_DIR / ".env.local", override=True)


def _resolve(env_var: str) -> Path:
    raw = os.getenv(env_var)
    if raw:
        p = Path(raw)
        return p if p.is_absolute() else (_IDS_DIR / p).resolve()
    return _DEFAULT


MODELS_PATH    = _resolve("MODELS_PATH")
ARTIFACTS_PATH = _resolve("ARTIFACTS_PATH")
DATABASE_URL   = os.getenv("DATABASE_URL", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")


def load_model(filename: str):
    return joblib.load(MODELS_PATH / filename)


def load_artifact(filename: str) -> pd.DataFrame:
    return pd.read_csv(ARTIFACTS_PATH / filename)
