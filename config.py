import os, secrets

base = os.path.dirname(os.path.abspath(__file__))
dataDir = os.environ.get("SDMSDATA", os.path.join(base, "data"))
blobDir = os.path.join(dataDir, "blobs")
os.makedirs(blobDir, exist_ok=True)
dbPath = os.path.join(dataDir, "sdms.db")
headPath = os.path.join(dataDir, "audit.head")

def loadKey(name):
    p = os.path.join(dataDir, name)
    if not os.path.exists(p):
        with open(p, "wb") as f:
            f.write(secrets.token_bytes(32))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    with open(p, "rb") as f:
        return f.read()

flaskKey = loadKey("flask.key")
auditKey = loadKey("audit.key")
maxUpload = 5 * 1024 * 1024
allowedExt = {"pdf", "txt", "docx", "png", "jpg", "jpeg", "xlsx", "pptx", "md"}
pbkdfIter = 600000
sessionMinutes = 30
sessionHours = 8
https = os.environ.get("SDMSHTTPS") == "1"
proxy = os.environ.get("SDMSPROXY") == "1"