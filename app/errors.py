"""Error pages. Users see a generic message; details go only to the server log
(design doc §10.4 — never leak table names, paths or stack traces)."""
from flask import Flask, render_template
from werkzeug.exceptions import HTTPException

MESSAGES = {
    400: ("Bad request", "The request could not be understood."),
    403: ("Access denied", "You do not have permission to view this page."),
    404: ("Not found", "The page you requested does not exist."),
    405: ("Not allowed", "That action is not allowed here."),
    413: ("File too large", "The uploaded file exceeds the size limit."),
    429: ("Too many requests", "Please slow down and try again shortly."),
    500: ("Something went wrong", "An internal error occurred. It has been logged."),
}


def init_errors(app: Flask) -> None:
    @app.errorhandler(HTTPException)
    def http_error(err: HTTPException):
        title, message = MESSAGES.get(err.code, (err.name, "An error occurred."))
        return render_template("errors/error.html", code=err.code, title=title, message=message), err.code

    @app.errorhandler(Exception)
    def unhandled(err: Exception):
        app.logger.exception("Unhandled error")
        title, message = MESSAGES[500]
        return render_template("errors/error.html", code=500, title=title, message=message), 500
