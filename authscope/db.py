"""SQLite connection management and parameterized queries."""
import sqlite3
from flask import current_app, g
from .models import SCHEMA


def get_db():
    if "db" not in g:
        db = sqlite3.connect(current_app.config["DATABASE_PATH"], timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        g.db = db
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def initialize(app):
    with app.app_context():
        conn = get_db()
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        conn.commit()


def project_by_id(project_id):
    return get_db().execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()


def save_import(project_id, filename, report):
    db = get_db()
    cur = db.execute("INSERT INTO captures(project_id,filename,imported_count,skipped_count) VALUES(?,?,?,?)",
                     (project_id, filename[:100], len(report.rows), report.total - len(report.rows)))
    capture_id = cur.lastrowid
    cols = ("host","scheme","port","method","path","route","query_keys","request_fields","response_fields","auth_kind","request_mime","response_mime","status","duration_ms")
    db.executemany("INSERT INTO traffic(project_id,capture_id," + ",".join(cols) + ") VALUES(" + ",".join("?" for _ in range(len(cols)+2)) + ")",
                   [(project_id, capture_id, *(row[c] for c in cols)) for row in report.rows])
    db.commit()
    return capture_id
