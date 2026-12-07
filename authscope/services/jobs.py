"""Local SQLite queue, CLI execution and bounded structured result collection."""
import json
import os
import signal
from pathlib import Path
import queue
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from .tools import build_command
from .security import preflight_target
from .results import parse_line, parse_dirsearch_report, MAX_RESULTS

MAX_JOB_SECONDS = 360
MAX_OUTPUT_BYTES = 3 * 1024 * 1024


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path):
    db = sqlite3.connect(path, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=15000")
    return db


def claim_next(db):
    db.execute("BEGIN IMMEDIATE")
    row = db.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
    if row:
        db.execute("UPDATE jobs SET status='running',started_at=? WHERE id=? AND status='queued'", (timestamp(), row["id"]))
    db.commit()
    return row


def set_status(db, job_id, status, error="", count=None):
    if count is None:
        db.execute("UPDATE jobs SET status=?, error_text=?, finished_at=? WHERE id=?", (status, error[:300], timestamp(), job_id))
    else:
        db.execute("UPDATE jobs SET status=?, error_text=?,result_count=?,finished_at=? WHERE id=?", (status, error[:300], count,timestamp(),job_id))
    db.commit()


def store_item(db, job, item):
    db.execute("""INSERT OR IGNORE INTO findings(job_id,project_id,tool,value,title,detail,severity)
                  VALUES(?,?,?,?,?,?,?)""", (job["id"],job["project_id"],item["tool"],item["value"],item["title"],item["detail"],item["severity"]))


def stop_process(proc):
    # Scan tools may spawn children. Stop the process group, not only the parent.
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=3)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        if proc.poll() is None:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
    except OSError:
        try: proc.terminate()
        except OSError: pass


def execute(db, job):
    project = db.execute("SELECT * FROM projects WHERE id=?", (job["project_id"],)).fetchone()
    if not project:
        set_status(db, job["id"], "failed", "Project no longer exists")
        return
    try:
        settings = json.loads(job["settings_json"])
        target, argv = build_command(job["tool"], project, job["target"], settings)
        preflight_target(target, project, job["tool"])
        if not shutil.which(argv[0]): raise ValueError(f"Binary not installed: {argv[0]}")
    except (ValueError, KeyError) as exc:
        set_status(db, job["id"], "failed", str(exc))
        return
    with tempfile.TemporaryDirectory(prefix="authscope-job-") as temp:
        report = Path(temp) / "paths.json"
        argv = [str(report) if part == "{report_file}" else part for part in argv]
        # Disable inherited proxy settings; no implicit corporate proxy or localhost proxy.
        env = {k:v for k,v in os.environ.items() if k.lower() not in {"http_proxy","https_proxy","all_proxy","no_proxy"}}
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                 stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", bufsize=1,
                 start_new_session=True, cwd=temp, env=env)
        except OSError as exc:
            set_status(db,job["id"],"failed",str(exc))
            return
        messages = queue.Queue(maxsize=256)
        def read_output():
            try:
                for line in proc.stdout:
                    messages.put(line, timeout=2)
            except (OSError, queue.Full):
                pass
            finally:
                messages.put(None)
        reader = threading.Thread(target=read_output, daemon=True)
        reader.start()
        start = time.monotonic()
        bytes_seen = 0
        count = 0
        errors = []
        reason = None
        ended = False
        try:
            while True:
                if time.monotonic() - start > MAX_JOB_SECONDS:
                    reason = "Maximum job duration exceeded"
                    stop_process(proc)
                    break
                state = db.execute("SELECT status FROM jobs WHERE id=?", (job["id"],)).fetchone()
                if not state or state["status"] == "cancelled":
                    reason = "Cancelled by user"
                    stop_process(proc)
                    break
                try:
                    line = messages.get(timeout=0.4)
                except queue.Empty:
                    if proc.poll() is not None and ended: break
                    continue
                if line is None:
                    ended = True
                    if proc.poll() is not None: break
                    continue
                bytes_seen += len(line.encode("utf-8"))
                if bytes_seen > MAX_OUTPUT_BYTES:
                    reason = "Output exceeded safety limit"
                    stop_process(proc)
                    break
                if count < MAX_RESULTS:
                    item = parse_line(job["tool"], line, project)
                    if item:
                        store_item(db, job, item)
                        count += 1
                        if count % 12 == 0:
                            db.commit()
                    elif len(errors) < 4 and not line.lstrip().startswith("{"):
                        errors.append(line.strip()[:80])
                if count >= MAX_RESULTS:
                    reason = "Result limit reached (1000)"
                    stop_process(proc)
                    break
        finally:
            if proc.poll() is None:
                stop_process(proc)
            if job["tool"] == "dirsearch" and not reason:
                for item in parse_dirsearch_report(report, project, target):
                    store_item(db, job, item)
            reader.join(timeout=2)
            if proc.stdout and not proc.stdout.closed:
                proc.stdout.close()
            db.commit()
        final_count = db.execute("SELECT COUNT(*) FROM findings WHERE job_id=?", (job["id"],)).fetchone()[0]
        if reason == "Cancelled by user":
            set_status(db, job["id"], "cancelled", reason, final_count)
        elif reason:
            set_status(db, job["id"], "failed", reason, final_count)
        elif proc.returncode:
            # Never persist arbitrary output here: may contain secrets / raw URLs.
            set_status(db, job["id"], "failed", f"{job['tool']} exit code {proc.returncode}. Check tool install/config.",final_count)
        else:
            set_status(db, job["id"], "done", count=final_count)


def worker_loop(path, once=False):
    db = connect(path)
    # Interrupted runs are marked as failed instead of becoming permanently stuck.
    db.execute("UPDATE jobs SET status='failed',error_text='Worker stopped before completion',finished_at=? WHERE status='running'", (timestamp(),))
    db.commit()
    try:
        while True:
            job = claim_next(db)
            if not job:
                if once: break
                time.sleep(1)
                continue
            try:
                execute(db,job)
            except Exception as exc:
                set_status(db, job["id"], "failed", f"Worker error: {type(exc).__name__}")
            if once: break
    except KeyboardInterrupt:
        pass
    finally:
        db.close()
