from flask import Blueprint, render_template, request, redirect, url_for, flash, g, abort
import audit, security
from database import getDb
from security import loginRequired, adminRequired

bp = Blueprint("admin", "admin")

@bp.route("/admin")
@loginRequired
@adminRequired
def panel():
    db = getDb()
    users = db.execute("SELECT id, username, role, active, lockUntil, created FROM users ORDER BY id").fetchall()
    docs = db.execute("SELECT d.id, u.username AS owner, d.size, d.created, d.modified "
                      "FROM docs d JOIN users u ON u.id=d.ownerId ORDER BY d.created DESC").fetchall()
    return render_template("admin.html", users=users, docs=docs)

@bp.route("/admin/toggle/<int:userId>", methods=["POST"])
@loginRequired
@adminRequired
def toggle(userId):
    if userId == g.user["id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("admin.panel"))
    db = getDb()
    u = db.execute("SELECT active FROM users WHERE id=?", (userId,)).fetchone()
    if u is None:
        abort(404)
    now = 0 if u["active"] else 1
    db.execute("UPDATE users SET active=? WHERE id=?", (now, userId))
    db.commit()
    if not now:
        security.dropSessions(userId)
    audit.log(g.user["id"], "ADMINTOGGLE", None, "user=%d active=%d" % (userId, now))
    return redirect(url_for("admin.panel"))

@bp.route("/audit")
@loginRequired
@adminRequired
def auditView():
    db = getDb()
    uid = request.args.get("user", type=int)
    if uid:
        rows = db.execute("SELECT * FROM audit WHERE userId=? ORDER BY id DESC LIMIT 200", (uid,)).fetchall()
    else:
        rows = db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    ok, broken = audit.verifyChain()
    return render_template("audit.html", rows=rows, ok=ok, broken=broken)