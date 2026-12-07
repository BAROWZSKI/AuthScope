import json
import shutil
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for, get_flashed_messages
from ..db import get_db
from ..decorators import project_required
from ..services.checklist import PHASES, STEPS
from ..services.security import preflight_target
from ..services.tools import TOOL_META, OPTIONS, defaults, build_command, preview, installed_tools

bp=Blueprint("recon",__name__,url_prefix="/projects/<int:project_id>/recon")


def selected_settings(tool, form):
    # An absent HTML checkbox is False. No unchecked optional CLI flag is applied.
    settings={key: key in form for key,*_ in OPTIONS[tool]}
    for field,default in (("rate","3"),("concurrency","2"),("timeout","8"),("depth","2")):
        settings[field]=form.get(field,default)
    return settings

@bp.get("")
@project_required
def overview(project_id):
    db=get_db()
    states={r["step_id"]:r for r in db.execute("SELECT * FROM checklist WHERE project_id=?",(project_id,)).fetchall()}
    completed=sum(r["state"]=="done" for r in states.values())
    total=len(STEPS)
    jobs=db.execute("SELECT * FROM jobs WHERE project_id=? ORDER BY id DESC LIMIT 6",(project_id,)).fetchall()
    stats={"subdomains":db.execute("SELECT COUNT(*) FROM findings WHERE project_id=? AND tool='subfinder'",(project_id,)).fetchone()[0],
           "urls":db.execute("SELECT COUNT(*) FROM findings WHERE project_id=? AND tool IN ('katana','dirsearch')",(project_id,)).fetchone()[0],
           "matches":db.execute("SELECT COUNT(*) FROM findings WHERE project_id=? AND tool='nuclei'",(project_id,)).fetchone()[0]}
    return render_template("recon.html", project=g.project, phases=PHASES, states=states, completed=completed,total=total,
        tools=TOOL_META,installed=installed_tools(),jobs=jobs,stats=stats,page="recon")

@bp.get("/tools/<tool>")
@project_required
def tool_page(project_id,tool):
    if tool not in TOOL_META: abort(404)
    db=get_db()
    jobs=db.execute("SELECT * FROM jobs WHERE project_id=? AND tool=? ORDER BY id DESC LIMIT 12",(project_id,tool)).fetchall()
    return render_template("tool.html", project=g.project, tool=tool, meta=TOOL_META[tool],
        options=OPTIONS[tool], defaults=defaults(tool), installed=bool(shutil.which(TOOL_META[tool]["binary"])),
        jobs=jobs,page="recon")

@bp.post("/preview/<tool>")
@project_required
def tool_preview(project_id, tool):
    if tool not in TOOL_META: abort(404)
    try:
        _,cmd=build_command(tool,g.project,request.form.get("target",""),selected_settings(tool, request.form))
        command=preview(cmd)
        return render_template("partials/command.html",command=command,error="")
    except ValueError as exc:
        return render_template("partials/command.html", command="", error=str(exc))

@bp.post("/run/<tool>")
@project_required
def start_job(project_id,tool):
    if tool not in TOOL_META: abort(404)
    if request.form.get("authorized")!="on":
        flash("Confirm you have authorization and accept the target's testing limits.","error")
        return redirect(url_for("recon.tool_page", project_id=project_id,tool=tool))
    settings=selected_settings(tool,request.form)
    try:
        target,cmd=build_command(tool,g.project,request.form.get("target",""),settings)
        if not shutil.which(TOOL_META[tool]["binary"]):
            raise ValueError(f"{tool} binary not found in PATH. See INSTALL.md")
        preflight_target(target,g.project,tool)
        db=get_db()
        if db.execute("SELECT 1 FROM jobs WHERE status IN ('queued','running') LIMIT 1").fetchone():
            raise ValueError("Only one active or queued scan is permitted at a time.")
        cur=db.execute("INSERT INTO jobs(project_id,tool,target,settings_json,command_preview) VALUES(?,?,?,?,?)",
                    (project_id,tool,target,json.dumps(settings),preview(cmd)))
        db.commit()
        flash(f"{TOOL_META[tool]['title']} scan queued. Make sure python worker.py is running.","success")
        return redirect(url_for("recon.job_detail",project_id=project_id,job_id=cur.lastrowid))
    except ValueError as exc:
        flash(str(exc),"error")
        return redirect(url_for("recon.tool_page",project_id=project_id,tool=tool))

@bp.get("/jobs/<int:job_id>")
@project_required
def job_detail(project_id,job_id):
    db=get_db()
    job=db.execute("SELECT * FROM jobs WHERE project_id=? AND id=?",(project_id,job_id)).fetchone()
    if not job: abort(404)
    findings=db.execute("SELECT * FROM findings WHERE job_id=? ORDER BY id DESC LIMIT 500",(job_id,)).fetchall()
    return render_template("job.html",project=g.project,job=job,findings=findings,page="recon")

@bp.get("/jobs/<int:job_id>/status")
@project_required
def job_status(project_id,job_id):
    db=get_db()
    job=db.execute("SELECT * FROM jobs WHERE project_id=? AND id=?",(project_id,job_id)).fetchone()
    if not job: abort(404)
    findings=db.execute("SELECT * FROM findings WHERE job_id=? ORDER BY id DESC LIMIT 120",(job_id,)).fetchall()
    return render_template("partials/job_status.html",job=job,findings=findings,project=g.project)

@bp.post("/jobs/<int:job_id>/cancel")
@project_required
def cancel_job(project_id,job_id):
    db=get_db()
    db.execute("UPDATE jobs SET status='cancelled',finished_at=CURRENT_TIMESTAMP WHERE id=? AND project_id=? AND status IN ('queued','running')",(job_id,project_id))
    db.commit()
    flash("Cancellation requested", "success")
    return redirect(url_for("recon.job_detail",project_id=project_id,job_id=job_id))

@bp.post("/checklist/<step_id>")
@project_required
def checklist_update(project_id,step_id):
    if step_id not in STEPS: abort(404)
    state=request.form.get("state","todo")
    if state not in ("todo","done","review"): abort(400)
    evidence=request.form.get("evidence","").strip()
    if len(evidence)>800: abort(400)
    db=get_db()
    db.execute("""INSERT INTO checklist(project_id,step_id,state,evidence) VALUES(?,?,?,?)
        ON CONFLICT(project_id,step_id) DO UPDATE SET state=excluded.state,evidence=excluded.evidence,updated_at=CURRENT_TIMESTAMP""",
        (project_id,step_id,state,evidence))
    db.commit()
    if request.headers.get("HX-Request")=="true":
        row=db.execute("SELECT * FROM checklist WHERE project_id=? AND step_id=?",(project_id,step_id)).fetchone()
        return render_template("partials/checklist_item.html",project=g.project,item=STEPS[step_id], saved=row)
    return redirect(url_for("recon.overview",project_id=project_id))
