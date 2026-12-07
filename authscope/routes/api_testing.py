"""Local API security workbench: endpoints, transient credentials, bounded tests."""
import json
from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for
from ..db import get_db
from ..decorators import project_required
from ..services.api_engine import (validate_url, candidate_ids, templates_from_har,
                                   run_authorization_test, run_lab_mass_assignment)

bp=Blueprint('api',__name__,url_prefix='/projects/<int:project_id>/api')


def _url(project_id):
    return url_for('api.overview',project_id=project_id)


@bp.get('')
@project_required
def overview(project_id):
    db=get_db()
    templates=db.execute('SELECT * FROM api_templates WHERE project_id=? ORDER BY id DESC LIMIT 150',(project_id,)).fetchall()
    runs=db.execute('SELECT id,test_type,verdict,created_at FROM api_test_runs WHERE project_id=? ORDER BY id DESC LIMIT 15',(project_id,)).fetchall()
    return render_template('api_workspace.html',project=g.project,templates=templates,runs=runs,
                           candidates=candidate_ids,page='api')


@bp.post('/templates')
@project_required
def add_template(project_id):
    method=request.form.get('method','GET').upper()
    if method not in ('GET','HEAD','POST','PUT','PATCH','DELETE'):
        flash('Unsupported HTTP method.','error')
        return redirect(_url(project_id))
    try:
        url=validate_url(request.form.get('url',''),g.project)
        label=request.form.get('label','').strip()[:110] or f'{method} {url}'[:110]
        body=request.form.get('body','')
        if len(body)>8192: raise ValueError('JSON request body exceeds 8 KB.')
        if body:
            json.loads(body)
    except (ValueError,TypeError) as exc:
        flash(str(exc),'error')
        return redirect(_url(project_id))
    db=get_db()
    db.execute('INSERT INTO api_templates(project_id,label,method,url,body,source) VALUES(?,?,?,?,?,?)',
               (project_id,label,method,url,body,'manual'))
    db.commit()
    flash('API request template saved. Do not store credentials, PII, or real secrets in the body.','success')
    return redirect(_url(project_id))


@bp.post('/import')
@project_required
def import_har(project_id):
    file=request.files.get('har')
    if not file or not (file.filename or '').lower().endswith('.har'):
        flash('Choose a .har file.','error')
        return redirect(_url(project_id))
    try:
        templates,total=templates_from_har(file.read(),g.project)
        db=get_db()
        existing={(r['method'],r['url']) for r in db.execute('SELECT method,url FROM api_templates WHERE project_id=?',(project_id,))}
        new=[x for x in templates if (x['method'],x['url']) not in existing]
        db.executemany('INSERT INTO api_templates(project_id,label,method,url,body,source) VALUES(?,?,?,?,?,?)',
                       [(project_id,t['label'],t['method'],t['url'],t['body'],t['source']) for t in new])
        db.commit()
        flash(f'Imported {len(new)} new endpoint templates from {total} HAR records. Credentials, request bodies and query strings were discarded.','success')
    except ValueError as exc:
        flash(str(exc),'error')
    return redirect(_url(project_id))


@bp.post('/templates/<int:template_id>/delete')
@project_required
def delete_template(project_id,template_id):
    db=get_db()
    db.execute('DELETE FROM api_templates WHERE id=? AND project_id=?',(template_id,project_id))
    db.commit()
    flash('API request template removed.','success')
    return redirect(_url(project_id))


@bp.post('/test')
@project_required
def run_test(project_id):
    if request.form.get('confirm_scope')!='on':
        flash('Confirm that both identities and the target are authorized for testing.','error')
        return redirect(_url(project_id))
    test_type=request.form.get('test_type','')
    template_id=request.form.get('template_id',type=int)
    db=get_db()
    template=db.execute('SELECT * FROM api_templates WHERE id=? AND project_id=?',(template_id,project_id)).fetchone() if template_id else None
    if not template and test_type!='bopla_write_lab':
        flash('Select a valid request template.','error')
        return redirect(_url(project_id))
    try:
        # Tokens are read from the POST and never inserted into the DB, session or logs.
        if test_type=='bopla_write_lab':
            result=run_lab_mass_assignment(g.project,token=request.form.get('token_a',''),auth_kind=request.form.get('auth_kind','bearer'))
        else:
            result=run_authorization_test(test_type,g.project,template,
                    token_a=request.form.get('token_a',''),token_b=request.form.get('token_b',''),
                    auth_kind=request.form.get('auth_kind','bearer'),
                    expected_fields=request.form.get('expected_fields',''),
                    public_enabled=current_app.config.get('ENABLE_PUBLIC_API_TESTS',False))
        cur=db.execute('INSERT INTO api_test_runs(project_id,template_id,test_type,verdict,result_json) VALUES(?,?,?,?,?)',
                       (project_id,template_id if template else None,test_type,result['verdict'],json.dumps(result,ensure_ascii=False)))
        db.commit()
        return redirect(url_for('api.run_detail',project_id=project_id,run_id=cur.lastrowid))
    except (ValueError,TypeError) as exc:
        flash(str(exc),'error')
    return redirect(_url(project_id))


@bp.get('/runs/<int:run_id>')
@project_required
def run_detail(project_id,run_id):
    row=get_db().execute('SELECT * FROM api_test_runs WHERE id=? AND project_id=?',(run_id,project_id)).fetchone()
    if row is None: abort(404)
    return render_template('api_result.html',project=g.project,run=row,result=json.loads(row['result_json']),page='api')


@bp.post('/demo')
@project_required
def seed_demo(project_id):
    if not g.project['lab_mode'] or g.project['scope_host'] not in ('localhost','127.0.0.1','::1'):
        flash('Demo API templates require a loopback lab project.','error')
        return redirect(_url(project_id))
    base='http://127.0.0.1:8765'
    items=[('Owner order — BOLA','GET',base+'/api/orders/101',''),
           ('Admin users — BFLA','GET',base+'/api/admin/users',''),
           ('Profile fields — BOPLA read','GET',base+'/api/profile',''),
           ('Profile update — mass assignment lab','PATCH',base+'/api/profile','{"role":"admin"}')]
    db=get_db()
    for name,method,url,body in items:
        if not db.execute('SELECT 1 FROM api_templates WHERE project_id=? AND url=? AND method=?', (project_id,url,method)).fetchone():
            db.execute('INSERT INTO api_templates(project_id,label,method,url,body,source) VALUES(?,?,?,?,?,?)',(project_id,name,method,url,body,'local test fixture'))
    db.commit()
    flash('Four local API lab request templates added. Start samples/unsafe_api_lab.py first.','success')
    return redirect(_url(project_id))
