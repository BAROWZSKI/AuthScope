import json
from pathlib import Path
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from ..db import get_db, save_import
from ..decorators import project_required
from ..services.har_parser import parse_har, candidate_reason

bp=Blueprint("traffic",__name__,url_prefix="/projects/<int:project_id>/traffic")

@bp.get("")
@project_required
def overview(project_id):
    db=get_db()
    rows=db.execute("""SELECT host,method,route,COUNT(*) hits,MIN(id) example_id, GROUP_CONCAT(DISTINCT status) statuses
        FROM traffic WHERE project_id=? GROUP BY host,method,route ORDER BY hits DESC LIMIT 500""",(project_id,)).fetchall()
    return render_template("traffic.html", project=g.project,rows=rows, candidate_reason=candidate_reason,page="api")

@bp.post("/import")
@project_required
def import_har(project_id):
    file=request.files.get("har")
    if not file or not file.filename or not file.filename.lower().endswith(".har"):
        flash("Choose a .har file", "error")
    else:
        try:
            report=parse_har(file.read(),g.project["scope_host"],bool(g.project["include_subdomains"]))
            save_import(project_id,Path(file.filename).name,report)
            flash(f"Imported {len(report.rows)} scoped HTTP records; raw credentials and bodies are NOT saved.","success")
        except (ValueError,UnicodeDecodeError) as exc:
            flash(str(exc),"error")
    return redirect(url_for("traffic.overview",project_id=project_id))

@bp.get("/requests/<int:record_id>")
@project_required
def record(project_id, record_id):
    row=get_db().execute("SELECT * FROM traffic WHERE project_id=? AND id=?",(project_id,record_id)).fetchone()
    if not row: abort(404)
    return render_template("traffic_record.html",project=g.project,item=row,
        query_keys=json.loads(row["query_keys"]),request_fields=json.loads(row["request_fields"]),
        response_fields=json.loads(row["response_fields"]),page="api")
