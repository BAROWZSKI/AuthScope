HTMX 2.x is an optional, local-only static dependency for hx-post / hx-get attributes.
Fetch the pinned release once (requires internet during setup only):
  curl -fsSL https://unpkg.com/htmx.org@2.0.7/dist/htmx.min.js -o authscope/static/vendor/htmx.min.js
If the file is absent, app.js supplies an intentionally small fallback for checklist saves and job polling.
No CDN calls are made by the running application.
