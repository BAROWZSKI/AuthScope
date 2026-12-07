"""Run separately from Flask: python worker.py [--once]."""
import sys
from authscope import create_app
from authscope.services.jobs import worker_loop

if __name__ == "__main__":
    app = create_app()
    worker_loop(app.config["DATABASE_PATH"], once="--once" in sys.argv)
