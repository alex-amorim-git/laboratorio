
import os
import hmac
import hashlib
from flask import Flask, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

PROTECTED = os.getenv("PROTECTED", "false").lower() == "true"

app.secret_key = os.environ["FLASK_SECRET"]
HMAC_KEY = os.environ["HMAC_KEY"].encode()

# Senha armazenada em hash scrypt
USERNAME = os.getenv("LOGIN_USER", "admin")
PASSWORD_HASH = generate_password_hash(
    os.getenv("LOGIN_PASSWORD", "admin123"),
    method="scrypt"
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=PROTECTED,
    SESSION_COOKIE_SAMESITE="Lax"
)


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    if username != USERNAME or not check_password_hash(
        PASSWORD_HASH, password
    ):
        return jsonify({"error": "Credenciais inválidas"}), 401

    session["user"] = username

    return jsonify({
        "message": "Login realizado com sucesso"
    }), 200


@app.route("/protected", methods=["GET"])
def protected():
    if "user" not in session:
        return jsonify({"error": "Acesso não autorizado"}), 401

    return jsonify({
        "message": "Área protegida",
        "user": session["user"]
    }), 200


# Verificação de integridade HMAC-SHA256
@app.route("/message", methods=["POST"])
def verify_message():
    data = request.get_json(silent=True) or {}

    message = data.get("message", "")
    signature = data.get("signature", "")

    expected = hmac.new(
        HMAC_KEY,
        message.encode(),
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(expected, signature):
        return jsonify({
            "error": "Mensagem alterada ou assinatura inválida"
        }), 400

    return jsonify({
        "message": "Integridade confirmada"
    }), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
