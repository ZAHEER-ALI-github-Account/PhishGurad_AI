"""Tests for accounts, sign-in, JWT handling, the temporary lockout and the key vault (Lab 03)."""

import base64
import itertools
import json
import secrets
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import Settings, check_settings, settings
from app.database import SessionLocal, engine
from app.main import app
from app.models import ActivityLog, User
from app.security import tokens
from app.security.deps import NOT_SIGNED_IN
from app.security.vault import decrypt_private_key, encrypt_private_key
from app.services import auth as auth_service

STRONG = "Correct-Horse-Battery-42"
GENERIC = {"detail": "Invalid username or password."}
_ids = itertools.count()


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def new_username(prefix: str = "user") -> str:
    return f"{prefix}{next(_ids)}_{secrets.token_hex(3)}"


def register(client, username, password=STRONG):
    return client.post("/api/auth/register", json={"username": username, "password": password})


def login(client, username, password=STRONG):
    return client.post("/api/auth/login", data={"username": username, "password": password})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def account(client):
    username = new_username()
    assert register(client, username).status_code == 201
    token = login(client, username).json()["access_token"]
    return {"username": username, "token": token, "headers": bearer(token)}


def db_dump() -> str:
    raw = engine.raw_connection()
    try:
        return "\n".join(raw.driver_connection.iterdump())
    finally:
        raw.close()


def b64url(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


# --- Register / login / me -----------------------------------------------------

def test_register_login_me(client):
    username = new_username()
    created = register(client, username)
    assert created.status_code == 201
    assert created.json()["username"] == username

    token = login(client, username)
    assert token.status_code == 200
    body = token.json()
    assert body["token_type"] == "bearer" and body["expires_in"] == 1800 and body["username"] == username

    me = client.get("/api/auth/me", headers=bearer(body["access_token"]))
    assert me.status_code == 200
    assert me.json()["username"] == username
    assert me.headers["cache-control"] == "no-store"


def test_usernames_are_case_insensitive(client):
    username = new_username("Mixed")
    assert register(client, username).status_code == 201
    assert login(client, username.upper()).status_code == 200
    assert register(client, username.lower()).status_code == 409


def test_duplicate_username_is_409(client, account):
    assert register(client, account["username"]).status_code == 409


@pytest.mark.parametrize("password, message", [
    ("Sh0rt!", "at least 10"),
    ("password123", "most common"),
    ("qwertyuiop", "most common"),
])
def test_weak_passwords_rejected(client, password, message):
    response = register(client, new_username(), password)
    assert response.status_code == 400
    assert message in response.json()["detail"]


def test_password_containing_username_rejected(client):
    username = new_username("sana")
    response = register(client, username, f"{username}-Secret-99")
    assert response.status_code == 400 and "username" in response.json()["detail"]


@pytest.mark.parametrize("username", ["ab", "has space", "x" * 33, "semi;colon"])
def test_invalid_username_is_422(client, username):
    assert register(client, username).status_code == 422


def test_password_stored_only_as_argon2id(client, account):
    assert STRONG not in db_dump()
    with SessionLocal() as db:
        user = db.query(User).filter_by(username=account["username"]).one()
    assert user.password_hash.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert STRONG not in user.password_hash


# --- Same error for wrong username and wrong password ---------------------------

def test_wrong_password_is_401_with_generic_message(client, account):
    response = login(client, account["username"], "Wrong-Password-123")
    assert response.status_code == 401
    assert response.json() == GENERIC


def test_unknown_username_gets_exactly_the_same_response(client, account):
    wrong_password = login(client, account["username"], "Wrong-Password-123")
    unknown_user = login(client, new_username("ghost"), "Wrong-Password-123")
    assert unknown_user.status_code == wrong_password.status_code == 401
    assert unknown_user.json() == wrong_password.json() == GENERIC
    assert unknown_user.headers.get("www-authenticate") == wrong_password.headers.get("www-authenticate")


# --- Temporary lockout -------------------------------------------------------

def test_lockout_after_5_failed_attempts(client, account):
    for _ in range(5):
        assert login(client, account["username"], "Wrong-Password-123").status_code == 401
    locked = login(client, account["username"])           # even the RIGHT password is refused now
    assert locked.status_code == 429
    assert "Too many failed sign-in attempts" in locked.json()["detail"]
    assert 1 <= int(locked.headers["retry-after"]) <= 300


def test_lockout_is_temporary(client, account, monkeypatch):
    for _ in range(5):
        login(client, account["username"], "Wrong-Password-123")
    assert login(client, account["username"]).status_code == 429

    later = datetime.now(timezone.utc) + timedelta(minutes=5, seconds=1)
    monkeypatch.setattr(auth_service, "utc_now", lambda: later)
    assert login(client, account["username"]).status_code == 200      # lock expired by itself
    # The failure count started again from zero: one wrong attempt is a normal 401.
    assert login(client, account["username"], "Wrong-Password-123").status_code == 401


def test_attempts_during_lockout_do_not_extend_it(client, account, monkeypatch):
    for _ in range(5):
        login(client, account["username"], "Wrong-Password-123")
    almost = datetime.now(timezone.utc) + timedelta(minutes=4)
    monkeypatch.setattr(auth_service, "utc_now", lambda: almost)
    still_locked = login(client, account["username"], "Wrong-Password-123")
    assert still_locked.status_code == 429
    assert int(still_locked.headers["retry-after"]) <= 61               # not reset to 5 minutes


def test_success_resets_the_failure_count(client, account):
    for _ in range(4):
        login(client, account["username"], "Wrong-Password-123")
    assert login(client, account["username"]).status_code == 200
    for _ in range(4):
        assert login(client, account["username"], "Wrong-Password-123").status_code == 401


def test_unknown_usernames_lock_exactly_like_real_ones(client, account):
    ghost = new_username("ghost")
    for _ in range(5):
        login(client, account["username"], "Wrong-Password-123")
        login(client, ghost, "Wrong-Password-123")
    real, fake = login(client, account["username"]), login(client, ghost)
    assert real.status_code == fake.status_code == 429
    assert real.json() == fake.json()


# --- JWT ---------------------------------------------------------------------

def test_token_is_hs256_signed_with_the_env_secret(account):
    header = jwt.get_unverified_header(account["token"])
    assert header["alg"] == "HS256"
    payload = jwt.decode(account["token"], settings.secret_key.get_secret_value(), algorithms=["HS256"])
    assert payload["exp"] - payload["iat"] == 30 * 60
    assert payload["type"] == "access"
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(account["token"], "some-other-secret-" + "y" * 40, algorithms=["HS256"])


def _user_id(client, account) -> str:
    return str(client.get("/api/auth/me", headers=account["headers"]).json()["id"])


def test_alg_none_token_rejected(client, account):
    now = int(datetime.now(timezone.utc).timestamp())
    payload = {"sub": _user_id(client, account), "type": "access", "iat": now, "exp": now + 600}
    for header in ({"alg": "none", "typ": "JWT"}, {"alg": "None", "typ": "JWT"}, {"alg": "NONE"}):
        unsigned = f"{b64url(header)}.{b64url(payload)}."
        response = client.get("/api/auth/me", headers=bearer(unsigned))
        assert response.status_code == 401
        assert response.json() == {"detail": NOT_SIGNED_IN}
    with pytest.raises(tokens.TokenError):
        tokens.decode_access_token(f"{b64url({'alg': 'none'})}.{b64url(payload)}.")


def test_other_algorithms_rejected_even_with_the_right_secret(client, account):
    now = datetime.now(timezone.utc)
    payload = {"sub": _user_id(client, account), "type": "access", "iat": now, "exp": now + timedelta(minutes=5)}
    hs512 = jwt.encode(payload, settings.secret_key.get_secret_value(), algorithm="HS512")
    assert client.get("/api/auth/me", headers=bearer(hs512)).status_code == 401


def test_token_signed_with_another_secret_rejected(client, account):
    now = datetime.now(timezone.utc)
    payload = {"sub": _user_id(client, account), "type": "access", "iat": now, "exp": now + timedelta(minutes=5)}
    forged = jwt.encode(payload, "attacker-secret-" + "z" * 40, algorithm="HS256")
    assert client.get("/api/auth/me", headers=bearer(forged)).status_code == 401


def test_tampered_payload_rejected(client, account):
    header, payload, signature = account["token"].split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["sub"] = str(int(claims["sub"]) + 1)
    tampered = f"{header}.{b64url(claims)}.{signature}"
    assert client.get("/api/auth/me", headers=bearer(tampered)).status_code == 401


def test_expired_token_rejected(client, account):
    user_id = int(_user_id(client, account))
    expired = tokens.create_access_token(user_id, now=datetime.now(timezone.utc) - timedelta(minutes=31))
    response = client.get("/api/auth/me", headers=bearer(expired))
    assert response.status_code == 401 and response.json() == {"detail": NOT_SIGNED_IN}


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer not.a.jwt"}, {"Authorization": "Bearer "}])
def test_missing_or_garbage_token_rejected(client, headers):
    response = client.get("/api/auth/me", headers=headers)
    assert response.status_code == 401 and response.json() == {"detail": NOT_SIGNED_IN}


# --- Secrets come from the environment and are checked at startup -------------

@pytest.mark.parametrize("secret", ["change-me", "", "x" * 31])
def test_weak_jwt_secret_is_a_startup_problem(secret):
    problems = check_settings(Settings(secret_key=SecretStr(secret)))
    assert any("PG_SECRET_KEY" in p for p in problems)


def test_strong_jwt_secret_passes():
    assert check_settings(Settings(secret_key=SecretStr("s" * 32))) == []


def test_prod_requires_a_valid_master_key():
    strong = SecretStr("s" * 48)
    bad = check_settings(Settings(env="prod", secret_key=strong, master_key=SecretStr("change-me-base64-32-bytes")))
    assert any("PG_MASTER_KEY" in p for p in bad)
    good_key = SecretStr(base64.b64encode(bytes(32)).decode())
    assert check_settings(Settings(env="prod", secret_key=strong, master_key=good_key)) == []


def test_app_refuses_to_start_with_placeholder_secret(monkeypatch):
    monkeypatch.setattr(settings, "secret_key", SecretStr("change-me"))
    with pytest.raises(RuntimeError, match="PG_SECRET_KEY"):
        with TestClient(app):
            pass


# --- Key vault ---------------------------------------------------------------

def _rsa_keys(client, password=None):
    return client.post("/api/crypto/rsa/keygen", json={"bits": 2048, "password": password}).json()


def test_vault_requires_sign_in(client):
    assert client.get("/api/crypto/keys").status_code == 401
    assert client.post("/api/crypto/keys", json={"name": "x", "public_pem": "x"}).status_code == 401


def test_vault_list_hides_private_key(client, account):
    keys = _rsa_keys(client)
    saved = client.post("/api/crypto/keys", headers=account["headers"],
                        json={"name": "My RSA key", "public_pem": keys["public_pem"], "private_pem": keys["private_pem"]})
    assert saved.status_code == 201
    assert saved.json()["has_private_key"] is True and saved.json()["algorithm"] == "rsa-2048"

    listed = client.get("/api/crypto/keys", headers=account["headers"])
    assert listed.status_code == 200
    entries = listed.json()
    assert len(entries) == 1
    assert set(entries[0]) == {"id", "name", "algorithm", "fingerprint", "has_private_key", "public_pem", "created_at"}
    private_body = keys["private_pem"].splitlines()[1]
    for response in (saved, listed):
        assert "PRIVATE KEY" not in response.text and private_body not in response.text


def test_vault_private_key_is_encrypted_at_rest(client, account):
    keys = _rsa_keys(client)
    client.post("/api/crypto/keys", headers=account["headers"],
                json={"name": "at rest", "public_pem": keys["public_pem"], "private_pem": keys["private_pem"]})
    dump = db_dump()
    assert "PRIVATE KEY" not in dump
    for line in keys["private_pem"].splitlines()[1:4]:
        assert line not in dump


def test_vault_export_needs_the_account_password(client, account):
    keys = _rsa_keys(client)
    key_id = client.post("/api/crypto/keys", headers=account["headers"],
                         json={"name": "export me", "public_pem": keys["public_pem"],
                               "private_pem": keys["private_pem"]}).json()["id"]
    wrong = client.post(f"/api/crypto/keys/{key_id}/export", headers=account["headers"],
                        json={"account_password": "not-my-password"})
    assert wrong.status_code == 403
    right = client.post(f"/api/crypto/keys/{key_id}/export", headers=account["headers"],
                        json={"account_password": STRONG})
    assert right.status_code == 200
    assert right.json()["private_pem"].strip() == keys["private_pem"].strip()
    assert right.headers["cache-control"] == "no-store"


def test_vault_entries_are_private_to_their_owner(client, account):
    keys = _rsa_keys(client)
    key_id = client.post("/api/crypto/keys", headers=account["headers"],
                         json={"name": "mine", "public_pem": keys["public_pem"],
                               "private_pem": keys["private_pem"]}).json()["id"]
    other = new_username("other")
    register(client, other)
    other_headers = bearer(login(client, other).json()["access_token"])
    assert client.get("/api/crypto/keys", headers=other_headers).json() == []
    assert client.post(f"/api/crypto/keys/{key_id}/export", headers=other_headers,
                       json={"account_password": STRONG}).status_code == 404
    assert client.delete(f"/api/crypto/keys/{key_id}", headers=other_headers).status_code == 404


def test_vault_rejects_a_private_key_from_another_pair(client, account):
    first, second = _rsa_keys(client), _rsa_keys(client)
    response = client.post("/api/crypto/keys", headers=account["headers"],
                           json={"name": "mismatch", "public_pem": first["public_pem"],
                                 "private_pem": second["private_pem"]})
    assert response.status_code == 400 and "does not belong" in response.json()["detail"]


def test_vault_public_key_only_and_delete(client, account):
    keys = client.post("/api/crypto/sign/keygen", json={"algorithm": "ed25519"}).json()
    saved = client.post("/api/crypto/keys", headers=account["headers"],
                        json={"name": "Ali's signing key", "public_pem": keys["public_pem"]}).json()
    assert saved["has_private_key"] is False and saved["algorithm"] == "ed25519"
    assert client.post(f"/api/crypto/keys/{saved['id']}/export", headers=account["headers"],
                       json={"account_password": STRONG}).status_code == 404
    assert client.delete(f"/api/crypto/keys/{saved['id']}", headers=account["headers"]).status_code == 204
    assert client.get("/api/crypto/keys", headers=account["headers"]).json() == []


def test_vault_password_protected_pem_is_checked_but_password_not_stored(client, account):
    keys = _rsa_keys(client, password="pem-pass-123")
    bad = client.post("/api/crypto/keys", headers=account["headers"],
                      json={"name": "protected", "public_pem": keys["public_pem"], "private_pem": keys["private_pem"]})
    assert bad.status_code == 400                      # the PEM password is needed to check the pair
    ok = client.post("/api/crypto/keys", headers=account["headers"],
                     json={"name": "protected", "public_pem": keys["public_pem"], "private_pem": keys["private_pem"],
                           "pem_password": "pem-pass-123"})
    assert ok.status_code == 201
    assert "pem-pass-123" not in db_dump()
    exported = client.post(f"/api/crypto/keys/{ok.json()['id']}/export", headers=account["headers"],
                           json={"account_password": STRONG}).json()
    assert exported["private_pem"].startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")


def test_vault_disabled_without_master_key(client, account, monkeypatch):
    keys = _rsa_keys(client)
    monkeypatch.setattr(settings, "master_key", SecretStr("change-me-base64-32-bytes"))
    with_private = client.post("/api/crypto/keys", headers=account["headers"],
                               json={"name": "x", "public_pem": keys["public_pem"], "private_pem": keys["private_pem"]})
    assert with_private.status_code == 503 and "PG_MASTER_KEY" in with_private.json()["detail"]
    public_only = client.post("/api/crypto/keys", headers=account["headers"],
                              json={"name": "x", "public_pem": keys["public_pem"]})
    assert public_only.status_code == 201


def test_vault_ciphertext_is_bound_to_its_owner():
    stored = encrypt_private_key("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", user_id=1)
    assert decrypt_private_key(stored, user_id=1).startswith("-----BEGIN PRIVATE KEY-----")
    with pytest.raises(ValueError):
        decrypt_private_key(stored, user_id=2)


# --- Audit log ---------------------------------------------------------------

def test_auth_events_are_logged_without_usernames_or_passwords(client):
    username = new_username("audit")
    register(client, username)
    login(client, username, "Wrong-Password-123")
    login(client, username)
    with SessionLocal() as db:
        rows = db.query(ActivityLog).filter(ActivityLog.section.in_(["auth", "password"])).all()
    assert {row.detail["mode"] for row in rows} >= {"register", "failure", "success"}
    for row in rows:
        assert set(row.detail) == {"cipher", "mode", "input_length"}
        assert row.detail["input_length"] == 0
    assert username not in str([(r.section, r.action, r.detail) for r in rows])
