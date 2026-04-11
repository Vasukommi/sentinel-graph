import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def get_database_path() -> Path:
    configured_path = os.getenv("SENTINEL_GRAPH_DB_PATH")
    if configured_path:
        return Path(configured_path).expanduser().resolve()
    return PROJECT_ROOT / "data" / "sentinel_graph.db"


def get_openai_api_key() -> str:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY is not configured.")
    return api_key


def get_openai_model() -> str:
    return os.getenv("SENTINEL_GRAPH_OPENAI_MODEL", "gpt-5-mini")


def get_openai_timeout_seconds() -> float:
    raw_timeout = os.getenv("SENTINEL_GRAPH_OPENAI_TIMEOUT_SECONDS", "30")
    return float(raw_timeout)
