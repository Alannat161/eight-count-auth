"""Eight Count Auth: SQLite-backed JWKS server.

Alanna Thompson — CSCE 3550, Project 3
"""

import base64
import os
import sqlite3
import time
import uuid
from collections import deque
from pathlib import Path
from threading import Lock

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

DATABASE = "totally_not_my_privateKeys.db"


def key_cipher():
    secret = os.environ.get("NOT_MY_KEY", "").encode()
    if len(secret) not in (16, 24, 32):
        raise ValueError("Set NOT_MY_KEY to a random 16, 24, or 32-byte AES key")
    return AESGCM(secret)


def seal(pem):
    nonce = os.urandom(12)
    return nonce + key_cipher().encrypt(nonce, pem, None)


def unseal(blob):
    return key_cipher().decrypt(blob[:12], blob[12:], None)


def generate_private_key():
    """Serialize a new RSA private key as PKCS1 PEM bytes."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def initialize_database(database):
    """Create the table and ensure expired and valid keys are available."""
    now = int(time.time())

    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS keys (
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
            """
        )

        connection.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                email TEXT UNIQUE, date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS auth_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, request_ip TEXT NOT NULL,
                request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                user_id INTEGER REFERENCES users(id)
            );
        """)
        connection.execute("PRAGMA secure_delete=ON")
        connection.execute("BEGIN IMMEDIATE")
        for kid, blob in connection.execute("SELECT kid, key FROM keys").fetchall():
            if blob.startswith(b"-----BEGIN "):
                serialization.load_pem_private_key(blob, password=None)
                connection.execute(
                    "UPDATE keys SET key=? WHERE kid=?", (seal(blob), kid)
                )
            else:
                unseal(blob)

        expired = connection.execute(
            "SELECT kid FROM keys WHERE exp <= ? LIMIT 1",
            (now,),
        ).fetchone()

        # Ensure a key remains valid for at least another hour at startup.
        valid = connection.execute(
            "SELECT kid FROM keys WHERE exp >= ? LIMIT 1",
            (now + 3600,),
        ).fetchone()

        if expired is None:
            connection.execute(
                "INSERT INTO keys (key, exp) VALUES (?, ?)",
                (seal(generate_private_key()), now - 3600),
            )

        if valid is None:
            connection.execute(
                "INSERT INTO keys (key, exp) VALUES (?, ?)",
                (seal(generate_private_key()), now + 7200),
            )


def read_keys(database, expired=False):
    """Read matching keys using bound SQL parameters."""
    now = int(time.time())

    with sqlite3.connect(database) as connection:
        connection.row_factory = sqlite3.Row

        if expired:
            rows = connection.execute(
                """
                SELECT kid, key, exp FROM keys
                WHERE exp <= ? ORDER BY exp DESC, kid DESC
                """,
                (now,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT kid, key, exp FROM keys
                WHERE exp > ? ORDER BY exp DESC, kid DESC
                """,
                (now,),
            ).fetchall()

    return rows


def encode_integer(value):
    """Encode an RSA integer in the base64url format required by JWK."""
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def public_jwk(row):
    """Derive public information without exposing private key material."""
    private_key = serialization.load_pem_private_key(
        unseal(row["key"]),
        password=None,
    )
    numbers = private_key.public_key().public_numbers()

    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": str(row["kid"]),
        "n": encode_integer(numbers.n),
        "e": encode_integer(numbers.e),
    }


def create_app(database=DATABASE):
    """Create an application with a configurable database for testing."""
    app = Flask(__name__)
    app.config["DATABASE"] = str(Path(database).resolve())
    initialize_database(app.config["DATABASE"])

    hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
    attempts = deque()
    lock = Lock()

    @app.post("/register")
    def register():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not all(
            isinstance(body.get(k), str) and body[k].strip()
            for k in ("username", "email")
        ):
            return jsonify(error="Username and email are required"), 400
        password = str(uuid.uuid4())
        try:
            with sqlite3.connect(app.config["DATABASE"]) as db:
                db.execute(
                    "INSERT INTO users(username, email, password_hash) VALUES (?, ?, ?)",
                    (body["username"], body["email"], hasher.hash(password)),
                )
        except sqlite3.IntegrityError:
            return jsonify(error="Username or email already registered"), 409
        return jsonify(password=password), 201

    @app.post("/auth")
    def authenticate():
        """Mock authentication and issue a signed JWT."""
        with lock:
            tick = time.monotonic()
            while attempts and attempts[0] <= tick - 1:
                attempts.popleft()
            if len(attempts) >= 10:
                return jsonify(error="Too many requests"), 429
            attempts.append(tick)
        expired = "expired" in request.args
        rows = read_keys(app.config["DATABASE"], expired=expired)

        if not rows:
            return jsonify(error="No matching signing key available"), 503

        row = rows[0]
        now = int(time.time())

        # Accept Basic auth, a JSON body, or no body for the test clients.
        username = "userABC"
        password = None
        credentials = request.authorization

        if credentials and credentials.type.lower() == "basic":
            password = credentials.password
            username = credentials.username or username
        else:
            body = request.get_json(silent=True)
            if isinstance(body, dict):
                password = body.get("password")
                supplied_username = body.get("username")
                if isinstance(supplied_username, str) and supplied_username:
                    username = supplied_username

        with sqlite3.connect(app.config["DATABASE"]) as db:
            user = db.execute(
                "SELECT id, password_hash FROM users WHERE username=?", (username,)
            ).fetchone()
        if user:
            try:
                if not isinstance(password, str):
                    return jsonify(error="Invalid credentials"), 401
                hasher.verify(user[1], password)
            except VerifyMismatchError:
                return jsonify(error="Invalid credentials"), 401

        # The expired route must return a JWT with an expired timestamp.
        expires = row["exp"] if expired else min(now + 3600, row["exp"])
        issued = min(now, expires - 1)

        token = jwt.encode(
            {"sub": username, "iat": issued, "exp": expires},
            unseal(row["key"]),
            algorithm="RS256",
            headers={"kid": str(row["kid"])},
        )
        user_id = user[0] if user else None
        with sqlite3.connect(app.config["DATABASE"]) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute(
                "INSERT INTO auth_logs(request_ip, user_id) VALUES (?, ?)",
                (request.remote_addr, user_id),
            )
            if user:
                db.execute(
                    "UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE id=?",
                    (user_id,),
                )
        return app.response_class(token, mimetype="text/plain")

    @app.get("/.well-known/jwks.json")
    def jwks():
        """Publish public keys for all unexpired database entries."""
        rows = read_keys(app.config["DATABASE"])
        return jsonify(keys=[public_jwk(row) for row in rows])

    return app


if __name__ == "__main__":
    application = create_app()
    print("Eight Count Auth | Alanna Thompson | CSCE 3550")
    print("SQLite-backed JWKS server listening on port 8080")
    application.run(host="127.0.0.1", port=8080, debug=False)
