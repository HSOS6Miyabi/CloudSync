"""Synthetic only: test the actual WPS receipt-adoption SQL and schema.
No account, existing database, service, or production build is opened.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sqlite3
import tempfile
import threading

SOURCE = Path(__file__).resolve().parents[1] / "src" / "wps" / "sync.rs"
INDEX = "wps_upload_revision_adopt"
INSERT = "INSERT INTO wps_upload_revision VALUES(?,?,?,?,?,?,?,?,?,?,?)"


def source_sql():
    text = SOURCE.read_text(encoding="utf-8")
    schema, = re.findall(r'db\.execute_batch\("(CREATE TABLE IF NOT EXISTS wps_upload_revision.+?)"\)\?', text)
    query, = re.findall(r'"(SELECT id,confirmed_id FROM wps_upload_revision .+?LIMIT 1)"', text)
    assert "wps_upload_revision_pending" in schema
    assert "CREATE INDEX IF NOT EXISTS " + INDEX + " ON" in schema
    return schema, query


def measure(db, sql, args):
    steps = 0

    def step():
        nonlocal steps
        steps += 1
        return 0

    db.set_progress_handler(step, 1)
    try:
        result = db.execute(sql, args).fetchall()
    finally:
        db.set_progress_handler(None, 0)
    return result, steps


def synthetic_query_case(schema, query):
    with sqlite3.connect(":memory:") as db:
        db.executescript(schema)
        # Model existing user schema upgrade (not a real user database).
        db.execute("DROP INDEX " + INDEX)
        rows = [(f"id-{i:05}", f"unrelated/{i}", 1, 2, "other", 3, 9, "0" * 64, 100, 3, 10)
                for i in range(3000)]
        rows.extend((f"shared-{i:05}", "wanted", 1, 2, "name", 3, 1, "1" * 64, 100, 99, 100 + i)
                    for i in range(1000))
        rows.extend([
            ("match-a", "wanted", 1, 2, "name", 3, 9, "1" * 64, 100, 3, 10),
            ("match-b", "wanted", 1, 2, "name", 3, 9, "1" * 64, 100, 3, 12),
            ("match-c", "wanted", 1, 2, "name", 3, 9, "1" * 64, 100, None, None),
            ("match-d", "wanted", 1, 2, "name", 4, 9, "1" * 64, 100, 4, 13),
            ("match-e", "wanted", 1, 2, "name", 0, 0, "1" * 64, 100, None, None),
        ])
        db.executemany(INSERT, rows)
        db.commit()
        args = [("wanted", 1, 2, "name", "1" * 64, 100, 3, 12),
                ("wanted", 1, 2, "name", "1" * 64, 100, 3, 9),
                ("wanted", 1, 2, "name", "1" * 64, 100, 4, 13),
                ("missing", 1, 2, "name", "1" * 64, 100, 3, 12),
                ("wanted", 1, 2, "name", "2" * 64, 100, 3, 12)]
        before_plan = db.execute("EXPLAIN QUERY PLAN " + query, args[0]).fetchall()
        before = [measure(db, query, p) for p in args]
        db.executescript(schema)
        db.executescript(schema)  # Existing schema upgrade is idempotent.
        after_plan = db.execute("EXPLAIN QUERY PLAN " + query, args[0]).fetchall()
        after = [measure(db, query, p) for p in args]
        assert any(INDEX in row[-1] and "SEARCH" in row[-1] for row in after_plan)
        assert not any("TEMP B-TREE" in row[-1] for row in after_plan)
        assert [x[0] for x in before] == [x[0] for x in after] == [[("match-b", 3)], [("match-e", None)], [("match-d", 4)], [], []]
        assert all(new[1] < old[1] for old, new in zip(before, after))
        assert db.execute("SELECT COUNT(*) FROM wps_upload_revision").fetchone() == (len(rows),)
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        print("EXPLAIN before:", before_plan, "after:", after_plan)
        print("VM steps (shared prefix included):", [x[1] for x in before], "->", [x[1] for x in after])


def concurrent_writes(schema, indexed):
    with tempfile.TemporaryDirectory(prefix="cloudsync-wps-receipt-index-fixture-") as temporary:
        path = Path(temporary) / "fixture.sqlite"
        db = sqlite3.connect(path)
        try:
            assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
            db.execute("PRAGMA synchronous=FULL")
            db.executescript(schema)
            if not indexed:
                db.execute("DROP INDEX " + INDEX)
            db.commit()
        finally:
            db.close()
        ready = threading.Barrier(2)

        def writer(who):
            db = sqlite3.connect(path, timeout=5)
            try:
                db.execute("PRAGMA synchronous=FULL")
                ready.wait(timeout=5)
                total = 0
                for batch in range(8):
                    db.execute("BEGIN IMMEDIATE")
                    for offset in range(16):
                        row = (f"{who}-{batch}-{offset}", "same", 1, 2, "name", 3, 9, "1" * 64, 100, 3, 10)
                        total += measure(db, INSERT, row)[1]
                    db.commit()
                return total
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=2) as workers:
            tasks = [workers.submit(writer, i) for i in range(2)]
            steps = sum(t.result(timeout=30) for t in tasks)
        db = sqlite3.connect(path)
        try:
            assert db.execute("SELECT COUNT(*) FROM wps_upload_revision").fetchone() == (256,)
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        finally:
            db.close()
        return steps


def main():
    schema, query = source_sql()
    print("SQLite", sqlite3.sqlite_version)
    synthetic_query_case(schema, query)
    old = concurrent_writes(schema, False)
    new = concurrent_writes(schema, True)
    print("Two concurrent WAL writers, 256 rows, INSERT VM steps:", old, "->", new)
    assert old > 0 and old < new <= old * 2, "unexpected index write amplification"
    print("PASS synthetic receipt query and concurrent schema-upgrade regression; no production database")


if __name__ == "__main__":
    main()
