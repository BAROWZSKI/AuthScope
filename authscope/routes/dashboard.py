from flask import Blueprint, render_template
from ..db import get_db

bp = Blueprint("dashboard", __name__)

@bp.get("/")
def index():
    db=get_db()
    projects=db.execute("""SELECT p.*, (SELECT COUNT(*) FROM jobs j WHERE j.project_id=p.id) AS runs,
           (SELECT COUNT(*) FROM findings f WHERE f.project_id=p.id) AS findings
           FROM projects p ORDER BY p.id DESC LIMIT 8""").fetchall()
    stats={"projects": db.execute("SELECT COUNT(*) FROM projects").fetchone()[0],
           "runs":db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0],
           "findings":db.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
           "traffic":db.execute("SELECT COUNT(*) FROM traffic").fetchone()[0]}
    return render_template("index.html",projects=projects,stats=stats,page="home")

@bp.get("/api-testing")
def api_testing():
    projects=get_db().execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
    return render_template("api_testing.html", projects=projects, page="api")
