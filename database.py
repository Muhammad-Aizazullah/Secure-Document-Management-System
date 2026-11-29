import sqlite3
from flask import g
import config

schema = """
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 pwHash BLOB NOT NULL, pwSalt BLOB NOT NULL, keySalt BLOB NOT NULL,
 rsaPub BLOB NOT NULL, xPub BLOB NOT NULL,
 rsaPrivEnc BLOB NOT NULL, xPrivEnc BLOB NOT NULL,
 failed INTEGER NOT NULL DEFAULT 0,
 lockUntil REAL NOT NULL DEFAULT 0,
 active INTEGER NOT NULL DEFAULT 1,
 created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS docs(
 id TEXT PRIMARY KEY,
 ownerId INTEGER NOT NULL,
 nameEnc BLOB NOT NULL,
 size INTEGER NOT NULL,
 sha TEXT NOT NULL,
 sig BLOB NOT NULL,
 signerId INTEGER NOT NULL,
 created REAL NOT NULL,
 modified REAL NOT NULL);
CREATE TABLE IF NOT EXISTS keys(
 docId TEXT NOT NULL,
 userId INTEGER NOT NULL,
 kind TEXT NOT NULL,
 role TEXT NOT NULL,
 wrapped BLOB NOT NULL,
 ephPub BLOB,
 expires REAL NOT NULL DEFAULT 0,
 grantedBy INTEGER,
 created REAL NOT NULL,
 PRIMARY KEY(docId, userId));
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts REAL NOT NULL,
 userId INTEGER,
 action TEXT NOT NULL,
 docId TEXT,
 detail TEXT,
 ip TEXT,
 prevHash TEXT NOT NULL,
 hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS auditNoUpdate BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append only'); END;
CREATE TRIGGER IF NOT EXISTS auditNoDelete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append only'); END;
"""

def getDb():
    if "db" not in g:
        g.db = sqlite3.connect(config.dbPath)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

def closeDb(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def initDb():
    db = sqlite3.connect(config.dbPath)
    db.executescript(schema)
    db.commit()
    db.close()