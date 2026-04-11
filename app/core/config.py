import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def get_database_path() -> Path:
    configured_path = os.getenv("SENTINEL_GRAPH_DB_PATH")
    if configured_path:
        return Path(configured_path).expanduser().resolve()
    return PROJECT_ROOT / "data" / "sentinel_graph.db"
