import os, sys, io, hashlib, tempfile, sqlite3
tmp = tempfile.mkdtemp()
os.environ["SDMSDATA"] = tmp
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as appmod
import config, audit

app = appmod.app
results = []

def check(name, cond, info=""):
    print(("PASS" if cond else "FAIL"), "-", name, info)
    results.append(bool(cond))

def tok(c):
    c.get("/login")
    with c.session_transaction() as s:
        return s["csrf"]

def post(c, url, data=None, **kw):
    d = dict(data or {})
    d["csrf"] = tok(c)
    return c.post(url, data=d, **kw)

def q(sql, args=()):
    con = sqlite3.connect(config.dbPath)
    con.row_factory = sqlite3.Row
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()

def raw(sql, args=()):
    con = sqlite3.connect(config.dbPath)
    try:
        con.execute(sql, args)
        con.commit()
    finally:
        con.close()

def up(c, name, data):
    return post(c, "/upload", {"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")

pw = "Str0ngPassw0rd"
root, alice, bob, carol = (app.test_client() for _ in range(4))
for c, n in ((root, "root"), (alice, "alice"), (bob, "bob"), (carol, "carol")):
    post(c, "/register", {"username": n, "password": pw})
for c, n in ((root, "root"), (alice, "alice"), (bob, "bob")):
    post(c, "/login", {"username": n, "password": pw})

secret = b"TOPSECRET alice payroll data 12345"
up(alice, "payroll.txt", secret)
docId = q("SELECT id FROM docs")[0]["id"]
blobFile = os.path.join(config.blobDir, docId + ".bin")

print("\n== 1 Unauthorized access")
check("bob cannot download alice document", bob.get("/download/" + docId).status_code == 404)
check("admin cannot read alice document", root.get("/download/" + docId).status_code == 404)

print("\n== 2 Identifier manipulation")
alt = docId[:-1] + ("0" if docId[-1] != "0" else "1")
ids = [alt, "1", "2", "../../etc/passwd", "0" * 32, docId.upper()]
check("guessed or altered ids all rejected", all(bob.get("/download/" + i).status_code == 404 for i in ids))

print("\n== 3 Storage exposure")
blob = open(blobFile, "rb").read()
dbBytes = open(config.dbPath, "rb").read()
check("plaintext not in blob", b"TOPSECRET" not in blob)
check("plaintext and file name not in database", b"TOPSECRET" not in dbBytes and b"payroll" not in dbBytes)

print("\n== 4 Document modification")
good = blob
bad = bytearray(blob)
bad[20] ^= 1
open(blobFile, "wb").write(bytes(bad))
check("modified blob detected", alice.get("/download/" + docId).status_code == 409)
raw("UPDATE docs SET sha=? WHERE id=?", (hashlib.sha512(bytes(bad)).hexdigest(), docId))
check("modified blob plus forged hash detected by signature", alice.get("/download/" + docId).status_code == 409)
open(blobFile, "wb").write(good)
raw("UPDATE docs SET sha=? WHERE id=?", (hashlib.sha512(good).hexdigest(), docId))
check("restored document downloads again", alice.get("/download/" + docId).data == secret)
check("TAMPER events logged", len(q("SELECT id FROM audit WHERE action='TAMPER'")) >= 2)

print("\n== 5 Privilege misuse")
post(alice, "/share/" + docId, {"username": "bob", "role": "viewer", "hours": "24"})
check("viewer bob can read", bob.get("/download/" + docId).data == secret)
check("viewer cannot update", post(bob, "/update/" + docId, {"file": (io.BytesIO(b"x"), "a.txt")}, content_type="multipart/form-data").status_code == 403)
check("viewer cannot delete", post(bob, "/delete/" + docId).status_code == 403)
check("viewer cannot open share page", bob.get("/share/" + docId).status_code == 403)
check("viewer cannot revoke", post(bob, "/revoke/%s/%d" % (docId, 1)).status_code == 403)
check("user cannot open admin panel", bob.get("/admin").status_code == 403)
check("user cannot open audit log", bob.get("/audit").status_code == 403)
check("missing CSRF token rejected", bob.post("/delete/" + docId, data={}).status_code == 400)
check("non ASCII CSRF token rejected without crash", bob.post("/delete/" + docId, data={"csrf": "\u00e9"}).status_code == 400)

print("\n== 6 Permission revocation")
before = open(blobFile, "rb").read()
bobUid = q("SELECT id FROM users WHERE username='bob'")[0]["id"]
post(alice, "/revoke/%s/%d" % (docId, bobUid))
check("bob denied after revoke", bob.get("/download/" + docId).status_code == 404)
check("bob key row removed", q("SELECT 1 FROM keys WHERE docId=? AND userId=?", (docId, bobUid)) == [])
check("document re-encrypted with a new key", open(blobFile, "rb").read() != before)
check("alice still reads", alice.get("/download/" + docId).data == secret)
print("NOTE: copies bob downloaded before revocation cannot be recalled.")

print("\n== 7 Audit tampering")
try:
    raw("UPDATE audit SET detail='edited' WHERE id=1")
    check("UPDATE blocked by trigger", False)
except sqlite3.DatabaseError as e:
    check("UPDATE blocked by trigger", "append only" in str(e), str(e))
with app.app_context():
    check("chain valid before attack", audit.verifyChain()[0])
orig = q("SELECT detail FROM audit WHERE id=2")[0]["detail"]
raw("DROP TRIGGER auditNoUpdate")
raw("UPDATE audit SET detail='edited' WHERE id=2")
with app.app_context():
    ok, where = audit.verifyChain()
check("edited record detected", (not ok) and where == 2, "first bad id=%s" % where)
raw("UPDATE audit SET detail=? WHERE id=2", (orig,))
with app.app_context():
    check("chain valid again after restore", audit.verifyChain()[0])
raw("DROP TRIGGER auditNoDelete")
raw("DELETE FROM audit WHERE id=(SELECT MAX(id) FROM audit)")
with app.app_context():
    check("deleted last record detected", not audit.verifyChain()[0])

print("\n== 8 Brute force")
for _ in range(5):
    post(carol, "/login", {"username": "carol", "password": "wrongPassw0rd"})
r = post(carol, "/login", {"username": "carol", "password": pw})
check("correct password refused while locked", carol.get("/").status_code == 302 and b"Invalid" in r.data)

print("\n== 9 Web attacks")
m = app.test_client()
r = post(m, "/login", {"username": "' OR '1'='1' --", "password": "x' OR '1'='1"})
check("SQL injection in login rejected", r.status_code == 401 and m.get("/").status_code == 302)
users0 = q("SELECT COUNT(*) c FROM users")[0]["c"]
post(m, "/register", {"username": "<script>alert(1)</script>", "password": pw})
post(m, "/register", {"username": "x'; DROP TABLE users;--", "password": pw})
post(m, "/register", {"username": "ALICE", "password": pw})
check("bad or duplicate usernames create no account", q("SELECT COUNT(*) c FROM users")[0]["c"] == users0)

up(alice, "<img src=x onerror=alert(1)>.txt", b"hello")
check("XSS in file name neutralised", b"<img src=x" not in alice.get("/").data)

n0 = q("SELECT COUNT(*) c FROM docs")[0]["c"]
up(alice, "shell.php", b"<?php echo 1;")
up(alice, "fake.pdf", b"<html><script>alert(1)</script></html>")
up(alice, "../../evil.txt", b"x\x00y")
check("php, fake pdf and binary text rejected", q("SELECT COUNT(*) c FROM docs")[0]["c"] == n0)
r = post(alice, "/upload", {"file": (io.BytesIO(b"a" * (6 * 1024 * 1024)), "big.txt")}, content_type="multipart/form-data")
check("oversized upload rejected", r.status_code == 413, str(r.status_code))

h = alice.get("/").headers
check("security headers present", "default-src 'self'" in h.get("Content-Security-Policy", "")
      and h.get("X-Frame-Options") == "DENY" and h.get("X-Content-Type-Options") == "nosniff"
      and h.get("Server") == "SecureDocs")

bob2 = app.test_client()
post(bob2, "/login", {"username": "bob", "password": pw})
val = bob2.get_cookie("sdms").value
post(bob2, "/logout")
evil = app.test_client()
evil.set_cookie("sdms", val)
check("old session cookie rejected after logout", evil.get("/").status_code == 302)
forged = val[:-3] + ("AAA" if val[-3:] != "AAA" else "BBB")
evil2 = app.test_client()
evil2.set_cookie("sdms", forged)
check("forged session cookie rejected", evil2.get("/").status_code == 302)

print("\n== 10 Password change")
newpw = "N3wStrongPass99"
bobB = app.test_client()
post(bobB, "/login", {"username": "bob", "password": pw})
post(bob, "/account", {"old": pw, "new": newpw, "again": newpw})
check("other sessions closed after password change", bobB.get("/").status_code == 302)
check("current session kept", bob.get("/").status_code == 200)
bobC = app.test_client()
post(bobC, "/login", {"username": "bob", "password": pw})
check("old password no longer works", bobC.get("/").status_code == 302)
post(bobC, "/login", {"username": "bob", "password": newpw})
check("new password works and keys still unlock", bobC.get("/").status_code == 200)

print("\nSummary: %d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)