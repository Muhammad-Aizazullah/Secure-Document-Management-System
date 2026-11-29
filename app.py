import time
from flask import Flask, render_template
import config, security, database
import auth, docs, admin

app = Flask("app")
if config.proxy:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = config.flaskKey
app.config.update(
    SESSION_COOKIE_NAME="sdms",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=config.https,
    MAX_CONTENT_LENGTH=config.maxUpload + 200 * 1024,
)
database.initDb()
app.teardown_appcontext(database.closeDb)
app.before_request(security.beforeRequest)
app.after_request(security.afterRequest)
app.jinja_env.globals["csrf"] = security.csrf

def fmtTime(t):
    if not t:
        return "never"
    return time.strftime("%d %b %Y, %H:%M", time.localtime(t))

def fmtSize(n):
    for unit in ("B", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return ("%d B" % n) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024

app.jinja_env.filters["ts"] = fmtTime
app.jinja_env.filters["filesize"] = fmtSize
app.register_blueprint(auth.bp)
app.register_blueprint(docs.bp)
app.register_blueprint(admin.bp)

@app.route("/privacy")
def privacy():
    return render_template("privacy.html")

@app.route("/terms")
def terms():
    return render_template("terms.html")

msgs = {400: "Bad request", 403: "Forbidden", 404: "Not found", 405: "Method not allowed",
        413: "File too large", 429: "Too many requests", 500: "Server error"}

def makeHandler(code):
    def handler(e):
        return render_template("error.html", code=code, msg=msgs[code]), code
    return handler

for c in msgs:
    app.register_error_handler(c, makeHandler(c))