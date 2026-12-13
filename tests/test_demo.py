"""Demo seeding: realistic data through the real code paths, audit chain intact."""
from app.analysis.models import AnalysisRun
from app.audit import verify_chain
from app.auth.models import User
from app.cases.models import Case


def test_seed_demo_fills_empty_database(app):
    result = app.test_cli_runner().invoke(args=["seed-demo", "--password", "demo passphrase for evitra"])
    assert result.exit_code == 0, result.output
    assert User.query.count() == 7
    statuses = {c.status for c in Case.query}
    assert {"submitted", "assigned", "under_examination", "peer_review", "report_approved"} <= statuses
    tools = {r.tool for r in AnalysisRun.query}
    assert {"email", "sqlite", "pdf", "archive", "hex", "metadata", "ela", "yara"} <= tools
    assert AnalysisRun.query.filter_by(status="ok").count() >= 8
    reproduced = [r for r in AnalysisRun.query if r.run_by_role == "reviewer"]
    assert reproduced
    assert verify_chain().ok


def test_seed_demo_refuses_non_empty_database(app, make_user):
    make_user()
    result = app.test_cli_runner().invoke(args=["seed-demo", "--password", "demo passphrase for evitra"])
    assert result.exit_code != 0 and "already has users" in result.output
