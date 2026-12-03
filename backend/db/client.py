import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

_DB_PATH = Path(os.getenv("SQLITE_DB_PATH", "data/vms.db"))
_lock = threading.Lock()
_client = None

_JSON_COLS = {"result", "assets"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_scanning (
    id TEXT PRIMARY KEY,
    filename TEXT,
    total_assets INTEGER DEFAULT 0,
    scan_name TEXT,
    status TEXT DEFAULT 'processing',
    created_at TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS asset_scan_rows (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    row_index INTEGER,
    ip TEXT,
    declared_role TEXT,
    data_classification TEXT,
    environment TEXT,
    owner TEXT,
    status TEXT DEFAULT 'pending',
    result TEXT,
    started_at TEXT,
    scanned_at TEXT
);

CREATE TABLE IF NOT EXISTS cve_exploitability (
    id TEXT PRIMARY KEY,
    cve_id TEXT UNIQUE,
    result TEXT,
    analysed_at TEXT
);

CREATE TABLE IF NOT EXISTS qualys_scans (
    id TEXT PRIMARY KEY,
    filename TEXT,
    total_rows INTEGER DEFAULT 0,
    scan_name TEXT,
    status TEXT DEFAULT 'processing',
    created_at TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS qualys_scan_rows (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    row_index INTEGER,
    status TEXT DEFAULT 'pending',
    result TEXT,
    started_at TEXT,
    scanned_at TEXT
);

CREATE TABLE IF NOT EXISTS recon_jobs (
    id TEXT PRIMARY KEY,
    domain TEXT,
    status TEXT DEFAULT 'processing',
    assets TEXT,
    total_assets INTEGER DEFAULT 0,
    error TEXT,
    created_at TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS attack_chains (
    id TEXT PRIMARY KEY,
    ip TEXT,
    total_vulns INTEGER DEFAULT 0,
    result TEXT,
    created_at TEXT
);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _serialize(val):
    if isinstance(val, (dict, list)):
        return json.dumps(val)
    return val


def _deserialize_row(row: sqlite3.Row) -> dict:
    d = dict(row)
    for col in _JSON_COLS:
        if col in d and isinstance(d[col], str):
            try:
                d[col] = json.loads(d[col])
            except (json.JSONDecodeError, TypeError):
                pass
    return d


class _QueryResult:
    def __init__(self, data: list[dict]):
        self.data = data


class _TableQuery:
    def __init__(self, conn: sqlite3.Connection, lock: threading.Lock, table: str):
        self._conn = conn
        self._lock = lock
        self._table = table
        self._op = "select"
        self._cols = "*"
        self._payload = None
        self._on_conflict = None
        self._filters: list[tuple[str, str, object]] = []
        self._order_col: str | None = None
        self._order_desc: bool = False
        self._limit: int | None = None

    def select(self, cols: str = "*"):
        self._op = "select"
        self._cols = cols
        return self

    def insert(self, payload: dict | list[dict]):
        self._op = "insert"
        self._payload = payload
        return self

    def update(self, payload: dict):
        self._op = "update"
        self._payload = payload
        return self

    def upsert(self, payload: dict, on_conflict: str = "id"):
        self._op = "upsert"
        self._payload = payload
        self._on_conflict = on_conflict
        return self

    def delete(self):
        self._op = "delete"
        return self

    def eq(self, col: str, val):
        self._filters.append((col, "=", val))
        return self

    def ilike(self, col: str, pattern: str):
        self._filters.append((col, "LIKE", pattern))
        return self

    def order(self, col: str, desc: bool = False):
        self._order_col = col
        self._order_desc = desc
        return self

    def limit(self, n: int):
        self._limit = n
        return self

    def _where_clause(self) -> tuple[str, list]:
        if not self._filters:
            return "", []
        clauses = []
        params = []
        for col, op, val in self._filters:
            if op == "LIKE":
                clauses.append(f"LOWER({col}) LIKE LOWER(?)")
            else:
                clauses.append(f"{col} = ?")
            params.append(val)
        return " WHERE " + " AND ".join(clauses), params

    def execute(self) -> _QueryResult:
        with self._lock:
            cur = self._conn.cursor()

            if self._op == "select":
                sql = f"SELECT {self._cols} FROM {self._table}"
                where, params = self._where_clause()
                sql += where
                if self._order_col:
                    direction = "DESC" if self._order_desc else "ASC"
                    sql += f" ORDER BY {self._order_col} {direction}"
                if self._limit is not None:
                    sql += f" LIMIT {int(self._limit)}"
                cur.execute(sql, params)
                rows = [_deserialize_row(r) for r in cur.fetchall()]
                return _QueryResult(rows)

            if self._op == "insert":
                items = self._payload if isinstance(self._payload, list) else [self._payload]
                inserted = []
                for item in items:
                    row = dict(item)
                    row.setdefault("id", str(uuid.uuid4()))
                    if self._table in ("asset_scanning", "qualys_scans", "recon_jobs", "attack_chains"):
                        row.setdefault("created_at", _now_iso())
                    cols = list(row.keys())
                    placeholders = ", ".join("?" for _ in cols)
                    vals = [_serialize(row[c]) for c in cols]
                    cur.execute(
                        f"INSERT INTO {self._table} ({', '.join(cols)}) VALUES ({placeholders})",
                        vals,
                    )
                    inserted.append(row)
                self._conn.commit()
                return _QueryResult(inserted)

            if self._op == "update":
                row = dict(self._payload)
                cols = list(row.keys())
                set_clause = ", ".join(f"{c} = ?" for c in cols)
                vals = [_serialize(row[c]) for c in cols]
                where, params = self._where_clause()
                cur.execute(f"UPDATE {self._table} SET {set_clause}{where}", vals + params)
                self._conn.commit()
                return _QueryResult([])

            if self._op == "upsert":
                row = dict(self._payload)
                row.setdefault("id", str(uuid.uuid4()))
                conflict_col = self._on_conflict or "id"
                cols = list(row.keys())
                placeholders = ", ".join("?" for _ in cols)
                vals = [_serialize(row[c]) for c in cols]
                update_cols = [c for c in cols if c != conflict_col]
                update_clause = ", ".join(f"{c} = excluded.{c}" for c in update_cols)
                sql = (
                    f"INSERT INTO {self._table} ({', '.join(cols)}) VALUES ({placeholders}) "
                    f"ON CONFLICT({conflict_col}) DO UPDATE SET {update_clause}"
                )
                cur.execute(sql, vals)
                self._conn.commit()
                return _QueryResult([row])

            if self._op == "delete":
                where, params = self._where_clause()
                cur.execute(f"DELETE FROM {self._table}{where}", params)
                self._conn.commit()
                return _QueryResult([])

            raise ValueError(f"Unsupported operation: {self._op}")


class SQLiteClient:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._lock = threading.Lock()

    def table(self, name: str) -> _TableQuery:
        return _TableQuery(self._conn, self._lock, name)


def get_db() -> SQLiteClient:
    global _client
    if _client is None:
        with _lock:
            if _client is None:
                _client = SQLiteClient(_DB_PATH)
    return _client


def reset_db() -> SQLiteClient:
    """Force-recreate the SQLite client."""
    global _client
    with _lock:
        _client = SQLiteClient(_DB_PATH)
    return _client
