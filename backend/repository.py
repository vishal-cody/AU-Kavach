import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Repository:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def initialize(db):
        db.execute("CREATE TABLE IF NOT EXISTS records (kind TEXT, id TEXT, body TEXT NOT NULL, PRIMARY KEY(kind,id))")
        db.execute("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, timestamp TEXT, action TEXT, detail TEXT)")
        for operation in ("UPDATE", "DELETE"):
            db.execute(f"""CREATE TRIGGER IF NOT EXISTS audit_no_{operation.lower()}
                        BEFORE {operation} ON audit BEGIN SELECT RAISE(ABORT, 'Audit is append-only'); END""")

    @staticmethod
    def list(db, kind):
        return [json.loads(row[0]) for row in db.execute(
            "SELECT body FROM records WHERE kind=? ORDER BY rowid", (kind,))]

    @staticmethod
    def get(db, kind, key):
        row = db.execute("SELECT body FROM records WHERE kind=? AND id=?", (kind, key)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def put(db, kind, body):
        db.execute("""INSERT INTO records VALUES (?,?,?)
                   ON CONFLICT(kind,id) DO UPDATE SET body=excluded.body""",
                   (kind, body["id"], json.dumps(body)))

    @staticmethod
    def audit(db, action, detail):
        db.execute("INSERT INTO audit(timestamp,action,detail) VALUES (?,?,?)", (now(), action, detail))

    @staticmethod
    def audit_log(db):
        rows = db.execute("SELECT id,timestamp,action,detail FROM audit ORDER BY id DESC")
        return [dict(zip(("id", "timestamp", "action", "detail"), row)) for row in rows]

