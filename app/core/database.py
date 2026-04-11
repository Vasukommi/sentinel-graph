import sqlite3

from app.core.config import get_database_path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    cloud_provider TEXT NOT NULL,
    account_name TEXT NOT NULL,
    region TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT NOT NULL,
    notes_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'mock',
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    control_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    recommended_fix TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS finding_analyses (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    model TEXT NOT NULL,
    risk_summary TEXT NOT NULL,
    impact TEXT NOT NULL,
    reasoning_json TEXT NOT NULL,
    remediation_steps_json TEXT NOT NULL,
    terraform_fix TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id),
    FOREIGN KEY (finding_id) REFERENCES findings(id)
);
"""


def get_connection() -> sqlite3.Connection:
    database_path = get_database_path()
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def init_database() -> None:
    with get_connection() as connection:
        connection.executescript(SCHEMA)
        _ensure_column(connection, "scans", "notes_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(connection, "findings", "source", "TEXT NOT NULL DEFAULT 'mock'")


def _ensure_column(
    connection: sqlite3.Connection,
    table_name: str,
    column_name: str,
    definition: str,
) -> None:
    existing_columns = {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    }
    if column_name not in existing_columns:
        connection.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")
