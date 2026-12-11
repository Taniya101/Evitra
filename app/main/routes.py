from flask import Blueprint, jsonify, render_template

from ..extensions import limiter

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    return render_template("main/index.html")


@bp.get("/health")
@limiter.exempt
def health():
    # Deliberately reveals nothing about versions or configuration.
    return jsonify(status="ok")
