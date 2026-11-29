import re, time, secrets, sqlite3
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, abort, g
import crypto, audit, security
from database import getDb

bp = Blueprint("auth", "auth")
userRe = re.compile(r"[A-Za-z0-9]{3,20}")
dummySalt = b"\x00" * 16
generic = "Invalid username or password, or the account is temporarily locked."
policy = "Password needs 10 to 128 characters with an upper case letter, a lower case letter and a digit."

def pwOk(p):
    return (10 <= len(p) <= 128 and re.search(r"[a-z]", p) is not None
            and re.search(r"[A-Z]", p) is not None and re.search(r"[0-9]", p) is not None)

@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if not security.hit("register", request.remote_addr, 10, 3600):
            audit.log(None, "RATELIMIT", None, "register")
            abort(429)
        name = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        if not userRe.fullmatch(name):
            flash("Username must be 3 to 20 letters or digits.", "error")
        elif not pwOk(pw):
            flash(policy, "error")
        else:
            db = getDb()
            count = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
            role = "admin" if count == 0 else "user"
            rPriv, rPub, xPriv, xPub = crypto.genUserKeys()
            ps, ks = crypto.newSalt(), crypto.newSalt()
            kek = crypto.deriveKek(pw, ks)
            try:
                cur = db.execute(
                    "INSERT INTO users(username,role,pwHash,pwSalt,keySalt,rsaPub,xPub,rsaPrivEnc,xPrivEnc,created) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (name, role, crypto.pwHash(pw, ps), ps, ks, rPub, xPub,
                     crypto.seal(kek, rPriv), crypto.seal(kek, xPriv), time.time()))
                db.commit()
            except sqlite3.IntegrityError:
                flash("That username is not available.", "error")
                return render_template("register.html")
            audit.log(cur.lastrowid, "REGISTER", None, role)
            flash("Account created. You can log in now.", "success")
            return redirect(url_for("auth.login"))
    return render_template("register.html")

@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method != "POST":
        return render_template("login.html")
    db = getDb()
    now = time.time()
    if not security.hit("login", request.remote_addr, 30, 300):
        audit.log(None, "RATELIMIT", None, "login")
        abort(429)
    name = request.form.get("username", "").strip().lower()
    pw = request.form.get("password", "")[:1024]
    u = db.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
    h = crypto.pwHash(pw, u["pwSalt"] if u else dummySalt)

    def fail():
        flash(generic, "error")
        return render_template("login.html"), 401

    if u is None:
        audit.log(None, "LOGINFAIL", None, "unknown user")
        return fail()
    if u["lockUntil"] > now:
        audit.log(u["id"], "LOCKED", None, "login while locked")
        return fail()
    if not u["active"]:
        audit.log(u["id"], "LOGINFAIL", None, "inactive account")
        return fail()
    if not secrets.compare_digest(h, u["pwHash"]):
        f = u["failed"] + 1
        lock = now + 300 if f >= 5 else 0
        db.execute("UPDATE users SET failed=?, lockUntil=? WHERE id=?", (0 if lock else f, lock, u["id"]))
        db.commit()
        audit.log(u["id"], "LOGINFAIL", None, "bad password" + (" (locked)" if lock else ""))
        return fail()
    kek = crypto.deriveKek(pw, u["keySalt"])
    try:
        rPriv = crypto.unseal(kek, u["rsaPrivEnc"])
        xPriv = crypto.unseal(kek, u["xPrivEnc"])
    except Exception:
        return fail()
    db.execute("UPDATE users SET failed=0, lockUntil=0 WHERE id=?", (u["id"],))
    db.commit()
    session.clear()
    sid = secrets.token_hex(16)
    session["uid"] = u["id"]
    session["sid"] = sid
    session["last"] = now
    session["start"] = now
    session["csrf"] = secrets.token_hex(16)
    security.store[sid] = {"uid": u["id"], "rsa": rPriv, "x": xPriv}
    audit.log(u["id"], "LOGIN", None, "")
    return redirect(url_for("docs.dashboard"))

@bp.route("/logout", methods=["POST"])
def logout():
    uid = session.get("uid")
    security.store.pop(session.get("sid"), None)
    session.clear()
    if uid:
        audit.log(uid, "LOGOUT", None, "")
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))

@bp.route("/account", methods=["GET", "POST"])
@security.loginRequired
def account():
    if request.method == "POST":
        if not security.hit("chpw", g.user["id"], 10, 3600):
            abort(429)
        u = g.user
        old = request.form.get("old", "")[:1024]
        new = request.form.get("new", "")
        again = request.form.get("again", "")
        if not secrets.compare_digest(crypto.pwHash(old, u["pwSalt"]), u["pwHash"]):
            audit.log(u["id"], "PWCHANGEFAIL", None, "wrong current password")
            flash("Current password is incorrect.", "error")
        elif new != again:
            flash("The new passwords do not match.", "error")
        elif not pwOk(new):
            flash(policy, "error")
        else:
            pk = security.privKeys()
            ps, ks = crypto.newSalt(), crypto.newSalt()
            kek = crypto.deriveKek(new, ks)
            db = getDb()
            db.execute("UPDATE users SET pwHash=?, pwSalt=?, keySalt=?, rsaPrivEnc=?, xPrivEnc=? WHERE id=?",
                       (crypto.pwHash(new, ps), ps, ks, crypto.seal(kek, pk["rsa"]), crypto.seal(kek, pk["x"]), u["id"]))
            db.commit()
            security.dropSessions(u["id"], keep=session.get("sid"))
            audit.log(u["id"], "PWCHANGE", None, "other sessions closed")
            flash("Password changed. Other sessions were logged out.", "success")
    return render_template("account.html")