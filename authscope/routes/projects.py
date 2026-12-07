from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from pathlib import Path
from ..db import get_db, save_import
from ..services.har_parser import parse_har
from ..decorators import project_required
from ..services.har_parser import normalize_scope

bp=Blueprint("projects",__name__,url_prefix="/projects")

@bp.get("")
def index():
    projects=get_db().execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
    return render_template("projects.html", projects=projects, page="projects")

@bp.post("")
def create():
    name=request.form.get("name","").strip()
    try:
        host=normalize_scope(request.form.get("scope",""))
        if len(name) not in range(1,101): raise ValueError("Project name must be 1–100 characters")
        lab=request.form.get("lab_mode")=="on"
        if host in ("127.0.0.1","localhost","::1") and not lab:
            raise ValueError("Choose loopback lab mode for local targets")
        if lab and host not in ("127.0.0.1","localhost","::1"):
            raise ValueError("Lab mode permits only explicit loopback targets")
    except ValueError as exc:
        flash(str(exc),"error")
        return redirect(url_for("projects.index"))
    db=get_db()
    cur=db.execute("INSERT INTO projects(name,scope_host,include_subdomains,lab_mode) VALUES(?,?,?,?)",
       (name,host,int(request.form.get("include_subdomains")=="on"),int(lab)))
    db.commit()
    flash("Project created. Confirm program authorization before scanning.","success")
    return redirect(url_for("recon.overview",project_id=cur.lastrowid))

@bp.get("/<int:project_id>")
@project_required
def detail(project_id):
    db=get_db()
    jobs=db.execute("SELECT * FROM jobs WHERE project_id=? ORDER BY id DESC LIMIT 8",(project_id,)).fetchall()
    return render_template("project_detail.html",project=g.project,jobs=jobs,page="projects")

@bp.post("/<int:project_id>/delete")
@project_required
def delete(project_id):
    db=get_db()
    if db.execute("SELECT 1 FROM jobs WHERE project_id=? AND status='running'",(project_id,)).fetchone():
        flash("Cannot delete a project while a scan is running","error")
        return redirect(url_for("projects.detail",project_id=project_id))
    db.execute("DELETE FROM projects WHERE id=?",(project_id,))
    db.commit()
    flash("Project deleted","success")
    return redirect(url_for("projects.index"))


@bp.post("/demo")
def load_demo():
    sample = Path(__file__).resolve().parents[2] / "samples" / "demo.har"
    report = parse_har(sample.read_bytes(), "shop.example.test", True)
    db = get_db()
    cur = db.execute("INSERT INTO projects(name,scope_host,include_subdomains) VALUES(?,?,?)",
                     ("Demo E-commerce API", "shop.example.test", 1))
    db.commit()
    save_import(cur.lastrowid,"demo.har",report)
    flash("Demo created with HTTP metadata only. No live targets were contacted.","success")
    return redirect(url_for("traffic.overview",project_id=cur.lastrowid))

@bp.post('/api-lab')
def load_api_lab():
    db=get_db()
    cur=db.execute('INSERT INTO projects(name,scope_host,include_subdomains,lab_mode) VALUES(?,?,?,?)',
                   ('Local API Authorization Lab','127.0.0.1',0,1))
    project_id=cur.lastrowid
    samples=[('Owner order — BOLA','GET','/api/orders/101',''),
             ('Admin user list — BFLA','GET','/api/admin/users',''),
             ('Profile data — BOPLA read','GET','/api/profile',''),
             ('Profile update — mass assignment','PATCH','/api/profile','{"role":"admin"}')]
    db.executemany('INSERT INTO api_templates(project_id,label,method,url,body,source) VALUES(?,?,?,?,?,?)',
      [(project_id,name,method,'http://127.0.0.1:8765'+path,body,'local lab fixture') for name,method,path,body in samples])
    db.commit()
    flash('Local API lab created with four example requests. Start the demo server using the LAB_GUIDE.md instructions.','success')
    return redirect(url_for('api.overview',project_id=project_id))
