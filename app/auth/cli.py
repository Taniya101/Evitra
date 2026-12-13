"""Command-line tools. The first admin is created here, never through the web."""
import click
from flask import Flask

from .. import audit, crypto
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

    @app.cli.command("rotate-keys")
    @click.option("--check", is_flag=True, help="Only report how many values still use an old key")
    def rotate_keys(check: bool):
        """Re-encrypt every stored secret with the current DATA_ENCRYPTION_KEY."""
        from ..evidence.models import Evidence

        items = []
        for user in User.query:
            for field in ("totp_secret_enc", "totp_pending_enc"):
                if getattr(user, field):
                    items.append((user, field, f"totp:{user.id}"))
        for ev in Evidence.query.filter(Evidence.key_wrapped.isnot(None)):
            items.append((ev, "key_wrapped", f"evidence:{ev.stored_name}"))

        stale = [i for i in items if crypto.needs_rewrap(getattr(i[0], i[1]))]
        click.echo(f"{len(items)} encrypted values, {len(stale)} still on an old key.")
        if check or not stale:
            return
        for obj, field, label in stale:
            setattr(obj, field, crypto.encrypt(crypto.decrypt(getattr(obj, field), label), label))
        db.session.commit()
        audit.record("crypto.keys_rotated", "crypto", rewrapped=len(stale),
                     key_id=crypto.key_id(bytes.fromhex(app.config["DATA_ENCRYPTION_KEY"])))
        click.echo(f"Re-encrypted {len(stale)} values. You can now remove the old key from DATA_ENCRYPTION_KEYS_OLD.")
