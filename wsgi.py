"""Entry point for a production server, e.g. `gunicorn wsgi:app`."""
from app import create_app

app = create_app()
