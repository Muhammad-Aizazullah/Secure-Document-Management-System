import io, os, re, time, uuid, hashlib, hmac
from flask import Blueprint, render_template, request, redirect, url_for, flash, g, abort, send_file
import config, crypto, audit, security
from database import getDb
from security import loginRequired, privKeys

bp = Blueprint("docs", "docs")
rank = {"viewer": 1, "editor": 2, "owner": 3}
zipMagic = (b"PK\x03\x04",)
magic = {"pdf": (b"%PDF-",), "png": (b"\x89PNG\r\n\x1a\n",), "jpg": (b"\xff\xd8\xff",),
         "jpeg": (b"\xff\xd8\xff",), "docx": zipMagic, "xlsx": zipMagic, "pptx": zipMagic}

def blobPath(docId):
    return os.path.join(config.blobDir, docId + ".bin")

def validId(docId):
    return re.fullmatch(r"[0-9a-f]{32}", docId) is not None

def sigData(docId, sha):
    return (docId + ":" + sha).encode()

def unwrapKey(k, pk):
    if k["kind"] == "owner":
        return crypto.rsaUnwrap(pk["rsa"], k["wrapped"])
    return crypto.dhUnwrap(pk["x"], k["ephPub"], k["wrapped"])

def getAccess(docId, need):
    db = getDb()
    uid = g.user["id"]
    if not validId(docId):
        audit.log(uid, "DENIED", docId[:40], "bad id format")
        abort(404)
    k = db.execute("SELECT * FROM keys WHERE docId=? AND userId=?", (docId, uid)).fetchone()
    if k is None or (k["expires"] and k["expires"] < time.time()):
        audit.log(uid, "DENIED", docId, "no permission")
        abort(404)
    if rank[k["role"]] < rank[need]:
        audit.log(uid, "PRIVILEGE", docId, "needed %s had %s" % (need, k["role"]))
        abort(403)
    try:
        return unwrapKey(k, privKeys()), k["role"]
    except Exception:
        audit.log(uid, "KEYFAIL", docId, "unwrap failed")
        abort(500)

def sealAndStore(docId, dek, data):
    blob = crypto.seal(dek, data, docId.encode())
    tmp = blobPath(docId) + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, blobPath(docId))
    return hashlib.sha512(blob).hexdigest()

def loadPlain(doc, dek):
    try:
        with open(blobPath(doc["id"]), "rb") as f:
            blob = f.read()
    except OSError:
        return None, "blob missing"
    if not hmac.compare_digest(hashlib.sha512(blob).hexdigest(), doc["sha"]):
        return None, "hash mismatch"
    s = getDb().execute("SELECT rsaPub FROM users WHERE id=?", (doc["signerId"],)).fetchone()
    if s is None or not crypto.verifySig(s["rsaPub"], doc["sig"], sigData(doc["id"], doc["sha"])):
        return None, "bad signature"
    try:
        return crypto.unseal(dek, blob, doc["id"].encode()), "ok"
    except Exception:
        return None, "auth tag failed"

def docName(doc, dek):
    try:
        return crypto.unseal(dek, doc["nameEnc"], (doc["id"] + "name").encode()).decode()
    except Exception:
        return "unreadable"

def cleanName(n):
    n = re.sub(r"[^A-Za-z0-9._ -]", "", os.path.basename(n or ""))[:100].strip()
    return n or "file"

def contentOk(ext, data):
    if ext in magic:
        return any(data.startswith(m) for m in magic[ext])
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\x00" not in data

def readUpload():
    f = request.files.get("file")
    if not f or not f.filename:
        return None, None, "No file selected."
    name = cleanName(f.filename)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in config.allowedExt:
        return None, None, "File type not allowed."
    data = f.read(config.maxUpload + 1)
    if len(data) == 0 or len(data) > config.maxUpload:
        return None, None, "File is empty or larger than 5 MB."
    if not contentOk(ext, data):
        return None, None, "File content does not match its type."
    return name, data, None

@bp.route("/")
@loginRequired
def dashboard():
    db = getDb()
    now = time.time()
    pk = privKeys()
    rows = db.execute(
        "SELECT d.*, k.role AS myRole, k.kind, k.wrapped, k.ephPub, k.expires, u.username AS owner "
        "FROM docs d JOIN keys k ON k.docId=d.id AND k.userId=? JOIN users u ON u.id=d.ownerId "
        "ORDER BY d.modified DESC", (g.user["id"],)).fetchall()
    items = []
    for r in rows:
        if r["expires"] and r["expires"] < now:
            continue
        try:
            name = docName(r, unwrapKey(r, pk))
        except Exception:
            name = "unreadable"
        ext = name.rsplit(".", 1)[-1].upper()[:4] if "." in name else "FILE"
        items.append({"id": r["id"], "name": name, "ext": ext, "owner": r["owner"], "role": r["myRole"],
                      "size": r["size"], "modified": r["modified"], "expires": r["expires"]})
    return render_template("dashboard.html", items=items)

@bp.route("/upload", methods=["POST"])
@loginRequired
def upload():
    if not security.hit("upload", g.user["id"], 30, 60):
        abort(429)
    name, data, err = readUpload()
    if err:
        audit.log(g.user["id"], "UPLOADREJECT", None, err)
        flash(err, "error")
        return redirect(url_for("docs.dashboard"))
    db = getDb()
    docId = uuid.uuid4().hex
    dek = crypto.newDek()
    sha = sealAndStore(docId, dek, data)
    sig = crypto.signData(privKeys()["rsa"], sigData(docId, sha))
    now = time.time()
    db.execute("INSERT INTO docs(id,ownerId,nameEnc,size,sha,sig,signerId,created,modified) VALUES(?,?,?,?,?,?,?,?,?)",
               (docId, g.user["id"], crypto.seal(dek, name.encode(), (docId + "name").encode()),
                len(data), sha, sig, g.user["id"], now, now))
    db.execute("INSERT INTO keys(docId,userId,kind,role,wrapped,ephPub,expires,grantedBy,created) VALUES(?,?,?,?,?,?,?,?,?)",
               (docId, g.user["id"], "owner", "owner", crypto.rsaWrap(g.user["rsaPub"], dek), None, 0, g.user["id"], now))
    db.commit()
    audit.log(g.user["id"], "UPLOAD", docId, "size=%d" % len(data))
    flash("Document encrypted and uploaded.", "success")
    return redirect(url_for("docs.dashboard"))

@bp.route("/download/<docId>")
@loginRequired
def download(docId):
    dek, role = getAccess(docId, "viewer")
    doc = getDb().execute("SELECT * FROM docs WHERE id=?", (docId,)).fetchone()
    if doc is None:
        abort(404)
    plain, status = loadPlain(doc, dek)
    if plain is None:
        audit.log(g.user["id"], "TAMPER", docId, status)
        return "Integrity check failed: the document was modified outside the application.", 409
    audit.log(g.user["id"], "DOWNLOAD", docId, "")
    return send_file(io.BytesIO(plain), as_attachment=True, download_name=docName(doc, dek),
                     mimetype="application/octet-stream")

@bp.route("/verify/<docId>", methods=["POST"])
@loginRequired
def verify(docId):
    dek, role = getAccess(docId, "viewer")
    doc = getDb().execute("SELECT * FROM docs WHERE id=?", (docId,)).fetchone()
    plain, status = loadPlain(doc, dek)
    if plain is None:
        audit.log(g.user["id"], "TAMPER", docId, status)
        flash("Integrity check failed: " + status + ".", "error")
    else:
        audit.log(g.user["id"], "VERIFY", docId, "ok")
        flash("Integrity OK. Hash, signature and authentication tag are valid.", "success")
    return redirect(url_for("docs.dashboard"))

@bp.route("/update/<docId>", methods=["POST"])
@loginRequired
def update(docId):
    if not security.hit("upload", g.user["id"], 30, 60):
        abort(429)
    dek, role = getAccess(docId, "editor")
    name, data, err = readUpload()
    if err:
        flash(err, "error")
        return redirect(url_for("docs.dashboard"))
    sha = sealAndStore(docId, dek, data)
    sig = crypto.signData(privKeys()["rsa"], sigData(docId, sha))
    db = getDb()
    db.execute("UPDATE docs SET size=?, sha=?, sig=?, signerId=?, modified=? WHERE id=?",
               (len(data), sha, sig, g.user["id"], time.time(), docId))
    db.commit()
    audit.log(g.user["id"], "UPDATE", docId, "size=%d" % len(data))
    flash("Document replaced with the new version.", "success")
    return redirect(url_for("docs.dashboard"))

@bp.route("/delete/<docId>", methods=["POST"])
@loginRequired
def delete(docId):
    getAccess(docId, "owner")
    db = getDb()
    try:
        os.remove(blobPath(docId))
    except OSError:
        pass
    db.execute("DELETE FROM keys WHERE docId=?", (docId,))
    db.execute("DELETE FROM docs WHERE id=?", (docId,))
    db.commit()
    audit.log(g.user["id"], "DELETE", docId, "")
    flash("Document deleted.", "success")
    return redirect(url_for("docs.dashboard"))

def shareList(docId):
    return getDb().execute(
        "SELECT k.userId, u.username, k.role, k.expires FROM keys k JOIN users u ON u.id=k.userId "
        "WHERE k.docId=? AND k.kind='share'", (docId,)).fetchall()

@bp.route("/share/<docId>", methods=["GET", "POST"])
@loginRequired
def share(docId):
    dek, role = getAccess(docId, "owner")
    db = getDb()
    doc = db.execute("SELECT * FROM docs WHERE id=?", (docId,)).fetchone()
    if request.method == "POST":
        uname = request.form.get("username", "").strip().lower()
        r = request.form.get("role", "")
        try:
            hours = int(request.form.get("hours", "168"))
        except ValueError:
            hours = 168
        hours = max(1, min(hours, 720))
        target = db.execute("SELECT * FROM users WHERE username=? AND active=1", (uname,)).fetchone()
        if r not in ("viewer", "editor"):
            flash("Invalid role.", "error")
        elif target is None or target["id"] == g.user["id"]:
            flash("Cannot share with that user.", "error")
        else:
            wrapped, eph = crypto.dhWrap(target["xPub"], dek)
            db.execute("INSERT OR REPLACE INTO keys(docId,userId,kind,role,wrapped,ephPub,expires,grantedBy,created) "
                       "VALUES(?,?,?,?,?,?,?,?,?)",
                       (docId, target["id"], "share", r, wrapped, eph, time.time() + hours * 3600,
                        g.user["id"], time.time()))
            db.commit()
            audit.log(g.user["id"], "SHARE", docId, "to=%s role=%s hours=%d" % (uname, r, hours))
            flash("Shared with %s as %s for %d hours." % (uname, r, hours), "success")
    return render_template("share.html", docId=docId, name=docName(doc, dek), shares=shareList(docId))

@bp.route("/revoke/<docId>/<int:userId>", methods=["POST"])
@loginRequired
def revoke(docId, userId):
    dek, role = getAccess(docId, "owner")
    db = getDb()
    doc = db.execute("SELECT * FROM docs WHERE id=?", (docId,)).fetchone()
    plain, status = loadPlain(doc, dek)
    if plain is None:
        audit.log(g.user["id"], "TAMPER", docId, "revoke blocked: " + status)
        flash("Cannot revoke safely: the document failed its integrity check.", "error")
        return redirect(url_for("docs.share", docId=docId))
    oldName = docName(doc, dek).encode()
    db.execute("DELETE FROM keys WHERE docId=? AND userId=? AND kind='share'", (docId, userId))
    newKey = crypto.newDek()
    sha = sealAndStore(docId, newKey, plain)
    sig = crypto.signData(privKeys()["rsa"], sigData(docId, sha))
    db.execute("UPDATE keys SET wrapped=? WHERE docId=? AND kind='owner'",
               (crypto.rsaWrap(g.user["rsaPub"], newKey), docId))
    for s in db.execute("SELECT k.userId, u.xPub FROM keys k JOIN users u ON u.id=k.userId "
                        "WHERE k.docId=? AND k.kind='share'", (docId,)).fetchall():
        w, e = crypto.dhWrap(s["xPub"], newKey)
        db.execute("UPDATE keys SET wrapped=?, ephPub=? WHERE docId=? AND userId=?", (w, e, docId, s["userId"]))
    db.execute("UPDATE docs SET nameEnc=?, sha=?, sig=?, signerId=?, modified=? WHERE id=?",
               (crypto.seal(newKey, oldName, (docId + "name").encode()), sha, sig, g.user["id"], time.time(), docId))
    db.commit()
    audit.log(g.user["id"], "REVOKE", docId, "user=%d key rotated" % userId)
    flash("Access revoked and the document key was rotated.", "success")
    return redirect(url_for("docs.share", docId=docId))