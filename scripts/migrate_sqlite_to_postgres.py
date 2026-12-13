"""
Copy the PhishGuard AI data from the local SQLite database to Postgres (Neon).

    python scripts/migrate_sqlite_to_postgres.py --target "<postgres url>"
    python scripts/migrate_sqlite_to_postgres.py                 # target from DATABASE_URL
    python scripts/migrate_sqlite_to_postgres.py --verify-only   # compare, write nothing

What it does:
1. creates any missing tables in the target (same models as the app);
2. refuses to continue if any target table already has rows (nothing is ever overwritten);
3. copies every table in foreign-key order, keeping the ids; SQLite stores times without
   a time zone, and the app always writes UTC, so they are copied as UTC;
4. moves each table's id counter past the copied ids, so new rows get fresh ids;
5. verifies: same row count in every table and every row identical.
All writes happen in ONE transaction: if anything fails, the target is left unchanged.

The target URL is never printed (it contains the password).
Key Vault entries stay encrypted with PG_MASTER_KEY: production must use the same key.
"""

import argparse
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import Integer, create_engine, func, inspect, select, text  # noqa: E402
from sqlalchemy.engine import Connection, Engine  # noqa: E402

from app import models  # noqa: E402,F401  (registers every table on Base.metadata)
from app.config import normalize_db_url  # noqa: E402
from app.database import Base  # noqa: E402

DEFAULT_SOURCE = ROOT / "backend" / "phishguard.db"
BATCH = 500


def _utc(value):
    """SQLite gives naive datetimes; the app only ever stores UTC."""
    if isinstance(value, datetime) and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _rows(conn: Connection, table) -> list[dict]:
    pk = list(table.primary_key.columns)
    result = conn.execute(select(table).order_by(*pk))
    return [{key: _utc(value) for key, value in row._mapping.items()} for row in result]


def _counts(conn: Connection) -> dict[str, int]:
    return {t.name: conn.execute(select(func.count()).select_from(t)).scalar_one() for t in Base.metadata.sorted_tables}


def _reset_sequences(conn: Connection) -> None:
    for table in Base.metadata.sorted_tables:
        pk = list(table.primary_key.columns)
        if len(pk) != 1 or not isinstance(pk[0].type, Integer):
            continue
        sequence = conn.execute(text("SELECT pg_get_serial_sequence(:t, :c)"), {"t": table.name, "c": pk[0].name}).scalar()
        if sequence:
            conn.execute(text(
                f'SELECT setval(:s, COALESCE((SELECT MAX("{pk[0].name}") FROM "{table.name}"), 1), '
                f'(SELECT MAX("{pk[0].name}") FROM "{table.name}") IS NOT NULL)'
            ), {"s": sequence})


def verify(source: Engine, target: Engine) -> bool:
    """Every table: same row count, every row identical."""
    ok = True
    with source.connect() as src, target.connect() as dst:
        for table in Base.metadata.sorted_tables:
            a, b = _rows(src, table), _rows(dst, table)
            same = a == b
            ok &= same
            print(f"  {table.name:<16} sqlite {len(a):>5}  postgres {len(b):>5}  {'OK' if same else 'DIFFERENT'}")
    return ok


def migrate(source: Engine, target: Engine) -> None:
    Base.metadata.create_all(target)
    with target.begin() as dst:
        existing = {name: n for name, n in _counts(dst).items() if n}
        if existing:
            raise SystemExit(f"Target already has data {existing} - nothing was changed. "
                             "Migrate only into an empty database.")
        with source.connect() as src:
            source_tables = set(inspect(source).get_table_names())
            for table in Base.metadata.sorted_tables:
                if table.name not in source_tables:
                    print(f"  {table.name:<16} not in the SQLite file — skipped")
                    continue
                rows = _rows(src, table)
                for start in range(0, len(rows), BATCH):
                    dst.execute(table.insert(), rows[start:start + BATCH])
                print(f"  {table.name:<16} {len(rows):>5} rows copied")
        _reset_sequences(dst)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--source", default=str(DEFAULT_SOURCE), help="SQLite file (default: backend/phishguard.db)")
    parser.add_argument("--target", default=os.environ.get("DATABASE_URL"), help="Postgres URL (default: $DATABASE_URL)")
    parser.add_argument("--verify-only", action="store_true", help="only compare source and target")
    args = parser.parse_args()

    if not args.target:
        raise SystemExit("No target: pass --target or set DATABASE_URL.")
    target_url = normalize_db_url(args.target)
    if not target_url.startswith("postgresql"):
        raise SystemExit("The target must be a Postgres URL.")
    source_path = Path(args.source)
    if not source_path.is_file():
        raise SystemExit(f"SQLite file not found: {source_path}")

    # Read the SQLite file without ever writing to it.
    source = create_engine(f"sqlite:///file:{source_path.as_posix()}?mode=ro&uri=true")
    target = create_engine(target_url)
    host = target.url.host
    print(f"Source: {source_path}\nTarget: Postgres on {host} (database {target.url.database})")

    if not args.verify_only:
        print("Copying...")
        migrate(source, target)
    print("Verifying...")
    if verify(source, target):
        print("All tables match.")
    else:
        raise SystemExit("Verification FAILED: the target differs from the SQLite file.")


if __name__ == "__main__":
    main()
