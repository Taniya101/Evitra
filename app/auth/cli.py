"""Command-line tools. The first admin is created here, never through the web."""
import click
from flask import Flask

from .. import audit
from ..extensions import db
from .models import User
from .passwords import hash_password, password_problems


def register_cli(app: Flask) -> None:
    @app.cli.command("create-admin")
    @click.option("--email", prompt=True, help="Admin email address")
    @click.option("--name", prompt=True, help="Admin full name")
    @click.password_option(help="Prompted securely; never pass passwords on the command line")
    def create_admin(email: str, name: str, password: str):
        """Create a lab admin account (2FA is set up at first sign-in)."""
        email = email.strip().lower()
        if User.query.filter_by(email=email).first():
            raise click.ClickException("A user with this email already exists.")
        problems = password_problems(password, email, name)
        if problems:
            raise click.ClickException(" ".join(problems))
        user = User(email=email, name=name.strip(), role="admin", password_hash=hash_password(password))
        db.session.add(user)
        db.session.commit()
        audit.record("user.created_admin_cli", f"user:{user.id}")
        click.echo(f"Admin created: {email}. Sign in to set up two-factor authentication.")
