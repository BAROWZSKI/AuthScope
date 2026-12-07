"""Flask application factory, local-only security policies, and Blueprints."""
from pathlib import Path
import os
import secrets


def local_secret(instance):
    filename = instance / "secret.key"
    if not filename.exists():
        try:
            fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as dest:
                dest.write(secrets.token_hex(32))
        except FileExistsError:
            pass
    return filename.read_text().strip()


def create_app(test_config=None):
    from flask import Flask, abort, request, session
    from .db import initialize, close_db
    app = Flask(__name__, instance_relative_config=True)
    instance = Path(app.instance_path)
    instance.mkdir(parents=True, exist_ok=True)
    app.config.update(SECRET_KEY=local_secret(instance),
                      DATABASE_PATH=str(instance / "authscope.db"),
                      MAX_CONTENT_LENGTH=12 * 1024 * 1024,
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      SESSION_COOKIE_SECURE=False,
                      ENABLE_PUBLIC_API_TESTS=os.environ.get("AUTHSCOPE_ENABLE_PUBLIC_API_TESTS") == "1")
    if test_config:
        app.config.update(test_config)
    Path(app.config["DATABASE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    initialize(app)

    @app.before_request
    def guard_requests():
        # Bound to loopback by run.py. Also check Host to limit DNS rebinding via browser.
        allowed = {"127.0.0.1", "localhost", "[::1]"}
        if not app.config.get("TESTING") and request.host.split(":")[0] not in allowed:
            abort(403)
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            actual = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
            expected = session.get("csrf_token", "")
            if not expected or not secrets.compare_digest(actual, expected):
                abort(400, description="Invalid CSRF token")

    @app.context_processor
    def inject():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"]}

    @app.after_request
    def add_headers(response):
        response.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
             "connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    from .routes.dashboard import bp as dashboard_bp
    from .routes.projects import bp as projects_bp
    from .routes.recon import bp as recon_bp
    from .routes.traffic import bp as traffic_bp
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(projects_bp)
    app.register_blueprint(recon_bp)
    app.register_blueprint(traffic_bp)
    from .routes.api_testing import bp as api_bp
    app.register_blueprint(api_bp)
    return app
