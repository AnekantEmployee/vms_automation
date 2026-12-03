#!/usr/bin/env python
"""
test_db_connection.py — Verify local SQLite database connectivity and schema.
"""

import os
import sys
from pathlib import Path
from dotenv import load_dotenv

GREEN = "\033[92m"
RED = "\033[91m"
RESET = "\033[0m"


def ok(msg):   print(f"  {GREEN}✓{RESET}  {msg}")
def fail(msg): print(f"  {RED}✗{RESET}  {msg}")


print(f"\n{'='*60}")
print("  SQLite Database Diagnostic")
print(f"{'='*60}\n")

load_dotenv()
db_path = Path(os.getenv("SQLITE_DB_PATH", "data/vms.db"))
ok(f"Database path: {db_path}")

try:
    from backend.db.client import get_db
    db = get_db()
    ok("SQLite client initialized and schema verified")
except Exception as e:
    fail(f"Failed to initialize SQLite client: {e}")
    sys.exit(1)

tables = [
    "asset_scanning",
    "asset_scan_rows",
    "cve_exploitability",
    "qualys_scans",
    "qualys_scan_rows",
    "recon_jobs",
]

for table in tables:
    try:
        res = db.table(table).select("id").limit(1).execute()
        ok(f"Table '{table}' ready ({len(res.data)} sample row(s))")
    except Exception as e:
        fail(f"Table '{table}' check failed: {e}")
        sys.exit(1)

print("\nAll SQLite checks passed.\n")
