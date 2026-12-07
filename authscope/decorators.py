"""Reusable route guards."""
from functools import wraps
from flask import abort, g
from .db import project_by_id


def project_required(view):
    @wraps(view)
    def wrapped(project_id, *args, **kwargs):
        project = project_by_id(project_id)
        if not project:
            abort(404)
        g.project = project
        return view(project_id, *args, **kwargs)
    return wrapped
