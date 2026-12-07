# Install AuthScope v1.0 (Ubuntu / Debian)

## Requirements

- Python 3.10+ (3.11 or 3.12 recommended), pip, venv.
- Internet **once** to install Flask and HTTPX into a virtualenv; running the built-in API test fixture requires no internet.
- Linux/macOS recommended; the app's recon adapters target common Linux CLI binaries.

```bash
unzip AuthScope-v1.0-API-MVP.zip
cd AuthScope-v1.0-API-MVP
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Start the API authorization lab

**Terminal 1** (project root):

```bash
python samples/unsafe_api_lab.py
```

**Terminal 2** (project root, with venv active):

```bash
python run.py
```

Open `http://127.0.0.1:5000` → API Testing → Create prepared API lab project. See [LAB_GUIDE.md](LAB_GUIDE.md) for exact BOLA/BFLA/BOPLA tests.

## Optional Recon Engine

Use a separate terminal with the same virtualenv:

```bash
python worker.py
```

The recon UI supports known Subfinder, Katana, Nuclei and dirsearch options, but the **external binaries are not bundled**. Install these separately according to their official documentation and ensure they are discoverable in `PATH`. Optional HTMX can be installed locally via `./install-htmx.sh` after internet access is available. Essential API lab UI works with regular HTML forms without HTMX.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests include live HTTP checks against a temporary loopback fixture and two Flask-dependent UI tests. The fixture tests need an available port 8765. A full successful run on Ubuntu with Flask installed should not skip the Flask tests.

## Public-target API testing — opt-in only

By default, all non-lab API HTTP execution is disabled. For an explicitly authorized *non-lab* target, start Flask with:

```bash
AUTHSCOPE_ENABLE_PUBLIC_API_TESTS=1 python run.py
```

Scope and egress validation are defense-in-depth but **not equivalent to a network sandbox**. Only GET replay/comparisons are implemented for remote scopes. For safer experiments keep this variable unset and use the bundled loopback fixture.

## GitHub publishing

At the project root, after verifying that no secrets are present:

```bash
git init
git add .
git status
git commit -m "AuthScope v1.0 academic API security MVP"
# After creating an empty GitHub repository, add its actual URL:
git remote add origin https://github.com/USERNAME/REPOSITORY.git
git branch -M main
git push -u origin main
```

Replace `USERNAME` and `REPOSITORY` with the actual repository identifiers. `.gitignore` excludes virtual environments, local SQLite databases, `instance/` and `.env`.

## Offline build note

The artifact was assembled and tested in a container where Flask was not installed and PyPI was inaccessible. Python execution of the authorization engine and real HTTP fixture, SQLite DDL, CLI test worker and Jinja syntax passed; web UI smoke tests were skipped in that environment. The package is intended to run after installing the listed requirements on your own Ubuntu machine.
