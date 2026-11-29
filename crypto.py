import os, hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidSignature
import config

DER = serialization.Encoding.DER
RAW = serialization.Encoding.Raw
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

def newSalt():
    return os.urandom(16)

def newDek():
    return os.urandom(32)

def pwHash(pw, salt):
    return hashlib.pbkdf2_hmac("sha512", pw.encode(), salt, config.pbkdfIter)

def deriveKek(pw, salt):
    return hashlib.pbkdf2_hmac("sha512", pw.encode(), salt, config.pbkdfIter, 32)

def seal(key, data, aad=b""):
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, data, aad)

def unseal(key, blob, aad=b""):
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)

def genUserKeys():
    r = rsa.generate_private_key(65537, 2048)
    rPriv = r.private_bytes(DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    rPub = r.public_key().public_bytes(DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    x = x25519.X25519PrivateKey.generate()
    xPriv = x.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    xPub = x.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)
    return rPriv, rPub, xPriv, xPub

def rsaWrap(pub, dek):
    return serialization.load_der_public_key(pub).encrypt(dek, OAEP)

def rsaUnwrap(priv, wrapped):
    return serialization.load_der_private_key(priv, None).decrypt(wrapped, OAEP)

def signData(priv, data):
    return serialization.load_der_private_key(priv, None).sign(data, PSS, hashes.SHA256())

def verifySig(pub, sig, data):
    try:
        serialization.load_der_public_key(pub).verify(sig, data, PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False

def dhKey(shared, ePub, xPub):
    return HKDF(hashes.SHA256(), 32, None, b"sdms-share" + ePub + xPub).derive(shared)

def dhWrap(xPub, dek):
    e = x25519.X25519PrivateKey.generate()
    shared = e.exchange(x25519.X25519PublicKey.from_public_bytes(xPub))
    ePub = e.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)
    return seal(dhKey(shared, ePub, xPub), dek, ePub + xPub), ePub

def dhUnwrap(xPriv, ePub, wrapped):
    x = x25519.X25519PrivateKey.from_private_bytes(xPriv)
    xPub = x.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)
    shared = x.exchange(x25519.X25519PublicKey.from_public_bytes(ePub))
    return unseal(dhKey(shared, ePub, xPub), wrapped, ePub + xPub)  