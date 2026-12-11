"""HTTP security headers added to every response (design doc §10.6).

Written by hand instead of using a library so every header is visible
and explained.
"""
from flask import Flask, redirect, request

# Only our own scripts, styles, images and fonts may load. No inline
# scripts or styles, so injected HTML (XSS) cannot run code.
CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])


def init_security(app: Flask) -> None:
    @app.after_request
    def set_headers(response):
        h = response.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"        # browser must not guess file types
        h["X-Frame-Options"] = "DENY"                  # no clickjacking via iframes
        h["Referrer-Policy"] = "no-referrer"           # tokens in URLs never leak
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if app.config.get("FORCE_HTTPS"):
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        # Pages may show case data: never cache them in shared caches.
        if not request.path.startswith("/static/"):
            h["Cache-Control"] = "no-store"
        h.pop("Server", None)
        return response

    @app.before_request
    def require_https():
        if app.config.get("FORCE_HTTPS") and not request.is_secure:
            # Behind a proxy, ProxyFix (see create_app) makes is_secure reliable.
            return redirect(request.url.replace("http://", "https://", 1), code=301)
        return None
