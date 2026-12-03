
import os
import hmac
import hashlib
import pytest

os.environ["FLASK_SECRET"] = "test-secret-key"
os.environ["HMAC_KEY"] = "test-hmac-key"
os.environ["LOGIN_USER"] = "admin"
os.environ["LOGIN_PASSWORD"] = "admin123"

import app as application

@pytest.fixture(params=[False, True], ids=["cenario-a", "cenario-b"])
def client(request):
    application.PROTECTED = request.param
    application.app.config["SESSION_COOKIE_SECURE"] = request.param
    application.app.config["TESTING"] = True

    with application.app.test_client() as client:
        yield client


def test_login_valido(client):
    response = client.post("/login", json={
        "username": "admin",
        "password": "admin123"
    })

    assert response.status_code == 200

    cookie = response.headers.get("Set-Cookie")
    assert "HttpOnly" in cookie

    if application.PROTECTED:
        assert "Secure" in cookie
    else:
        assert "Secure" not in cookie


def test_senha_errada(client):
    response = client.post("/login", json={
        "username": "admin",
        "password": "senha-errada"
    })

    assert response.status_code == 401


def test_acesso_sem_sessao(client):
    response = client.get("/protected")

    assert response.status_code == 401


def test_mensagem_integra(client):
    message = "Mensagem original"

    signature = hmac.new(
        b"test-hmac-key",
        message.encode(),
        hashlib.sha256
    ).hexdigest()

    response = client.post("/message", json={
        "message": message,
        "signature": signature
    })

    assert response.status_code == 200
    assert response.json["message"] == "Integridade confirmada"


def test_mensagem_alterada(client):
    original = "Mensagem original"

    signature = hmac.new(
        b"test-hmac-key",
        original.encode(),
        hashlib.sha256
    ).hexdigest()

    response = client.post("/message", json={
        "message": "Mensagem modificada",
        "signature": signature
    })

    assert response.status_code == 400
