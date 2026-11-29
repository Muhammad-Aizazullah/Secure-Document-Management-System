import time, hmac, hashlib, threading
from flask import request, has_request_context
from database import getDb
import config

lock = threading.Lock()
zero = "0" * 64

def calc(prev, ts, userId, action, docId, detail, ip):
    msg = "|".join(str(x) for x in [prev, ts, userId, action, docId, detail, ip])
    return hmac.new(config.auditKey, msg.encode(), hashlib.sha512).hexdigest()

def log(userId, action, docId=None, detail=""):
    db = getDb()
    ip = request.remote_addr if has_request_context() else None
    docId = None if docId is None else str(docId)[:64]
    detail = str(detail)[:200]
    with lock:
        row = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else zero
        ts = time.time()
        h = calc(prev, ts, userId, action, docId, detail, ip)
        cur = db.execute(
            "INSERT INTO audit(ts,userId,action,docId,detail,ip,prevHash,hash) VALUES(?,?,?,?,?,?,?,?)",
            (ts, userId, action, docId, detail, ip, prev, h))
        db.commit()
        with open(config.headPath, "w") as f:
            f.write("%d:%s" % (cur.lastrowid, h))

def verifyChain():
    db = getDb()
    prev = zero
    last = None
    for r in db.execute("SELECT * FROM audit ORDER BY id"):
        good = calc(prev, r["ts"], r["userId"], r["action"], r["docId"], r["detail"], r["ip"])
        if r["prevHash"] != prev or not hmac.compare_digest(good, r["hash"]):
            return False, r["id"]
        prev = r["hash"]
        last = r
    try:
        with open(config.headPath) as f:
            head = f.read().strip()
    except OSError:
        head = ""
    if head:
        if last is None or head != "%d:%s" % (last["id"], last["hash"]):
            return False, -1
    return True, None