import base64
import os
from datetime import datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()

public_key = None
aes_key = None


class KeyRequest(BaseModel):
    public_key: str


@app.post("/register-key")
def register_key(req: KeyRequest):
    global public_key
    try:
        der = base64.b64decode(req.public_key)
        public_key = serialization.load_der_public_key(der)
    except Exception:
        raise HTTPException(status_code=400, detail="Niepoprawny klucz publiczny")
    return {"status": "ok"}


@app.get("/get-secret")
def get_secret():
    global aes_key
    if public_key is None:
        raise HTTPException(status_code=400, detail="Najpierw zarejestruj klucz publiczny (/register-key)")
    if aes_key is None:
        aes_key = os.urandom(32)
    encrypted = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {"encrypted_secret": base64.b64encode(encrypted).decode()}


@app.get("/get-message")
def get_message():
    if aes_key is None:
        raise HTTPException(status_code=400, detail="Brak klucza AES, najpierw wywolaj /get-secret")
    text = f"Pozdrowienia z serwera, czas: {datetime.now().isoformat()}"
    iv = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(iv, text.encode("utf-8"), None)
    return {"ciphertext": base64.b64encode(iv + ct).decode()}
