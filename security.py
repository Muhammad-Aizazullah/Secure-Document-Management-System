import hmac, secrets, time, functools
from flask import session, request, g, abort, redirect, url_for
from database import getDb
import config, audit

store = {}
hits = {}

def hit(bucket, key, limit, window):
    now = time.time()
    k = (bucket, key)
    q = [t for t in hits.get(k, []) if now - t < window]
    if len(q) >= limit:
        hits[k] = q
        return False
    q.append(now)
    hits[k] = q
    if len(hits) > 5000:
        for kk in list(hits):
            if not hits[kk] or now - hits[kk][-1] > 3600:
                hits.pop(kk, None)
    return True

def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

def privKeys():
    return store.get(session.get("sid"))

def dropSessions(userId, keep=None):
    for sid in [s for s, v in store.items() if v["uid"] == userId and s != keep]:
        store.pop(sid, None)

def endSession():
    store.pop(session.get("sid"), None)
    session.clear()
    csrf()

def beforeRequest():
    g.user = None
    if not hit("global", request.remote_addr, 600, 60):
        abort(429)
    csrf()
    if request.method == "POST":
        sent = request.form.get("csrf", "").encode()
        if not hmac.compare_digest(sent, session.get("csrf", "").encode()):
            audit.log(session.get("uid"), "CSRFFAIL", None, request.path)
            abort(400)
    uid = session.get("uid")
    entry = store.get(session.get("sid"))
    if uid and entry and entry["uid"] == uid:
        now = time.time()
        if (now - session.get("last", 0) > config.sessionMinutes * 60
                or now - session.get("start", 0) > config.sessionHours * 3600):
            endSession()
            return
        u = getDb().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
        if u is None:
            endSession()
            return
        g.user = u
        session["last"] = now
    elif uid:
        session.clear()
        csrf()

def afterRequest(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Server"] = "SecureDocs"
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        resp.headers["Pragma"] = "no-cache"
    if config.https:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp

def loginRequired(f):
    @functools.wraps(f)
    def wrap(*a, **k):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return f(*a, **k)
    return wrap

def adminRequired(f):
    @functools.wraps(f)
    def wrap(*a, **k):
        if g.user["role"] != "admin":
            audit.log(g.user["id"], "PRIVILEGE", None, "admin area " + request.path)
            abort(403)
        return f(*a, **k)
    return wrap