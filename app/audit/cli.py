"""`flask verify-audit` — re-verify the audit chain from the command line or a cron job.
Exits with status 1 if the chain is broken, so monitoring can alert on it."""
import sys

import click
from flask import Flask

from . import record, verify_chain


def register_cli(app: Flask) -> None:
    @app.cli.command("verify-audit")
    def verify_audit():
        """Re-hash the whole audit log and report whether it is intact."""
        report = verify_chain()
        record("audit.chain_verified", "audit", ok=report.ok, checked=report.checked, via="cli")
        if report.ok:
            click.echo(f"OK — {report.checked} entries verified. Head: {report.head_hash}")
            return
        click.echo(f"BROKEN at entry #{report.broken_at}: {report.reason}", err=True)
        sys.exit(1)
