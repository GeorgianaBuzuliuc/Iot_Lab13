"""
Lab 13 - Securizarea unui serviciu RESTful cu JWT
Serviciu Python/Flask pentru autentificare si autorizare pe roluri
"""

from flask import Flask, request, jsonify
from flask_jwt_extended import (
    JWTManager, create_access_token,
    get_jwt_identity, verify_jwt_in_request,
    get_jwt
)
from datetime import timedelta

app = Flask(__name__)

# ─── Configurare JWT ───────────────────────────────────────────────────────────
app.config["JWT_SECRET_KEY"] = "super-secret-key-schimba-asta-in-productie"
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)

jwt = JWTManager(app)

# ─── Baza de date simulata (in memorie) ───────────────────────────────────────
USERS = {
    "user1": {"passwd": "parola1", "role": "admin"},
    "user2": {"passwd": "parola2", "role": "owner"},
    "user3": {"passwd": "parolaX", "role": "owner"},
}

# Store pentru token-urile active (whitelist)
# cheie: jti (JWT ID unic), valoare: username
jwt_store: dict[str, str] = {}


# ─── Helper: extrage token-ul din header Authorization ────────────────────────
def extract_bearer_token():
    """
    Returneaza token-ul din header-ul 'Authorization: Bearer <token>'
    sau None daca header-ul lipseste / are format gresit.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    return auth_header[len("Bearer "):]


# ─── POST /auth  →  LOGIN ──────────────────────────────────────────────────────
@app.route("/auth", methods=["POST"])
def login():
    """
    INPUT  (JSON body): { "username": "...", "password": "..." }
    OUTPUT (JSON):      { "token": "<JWT>" }  sau mesaj de eroare
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Corp de mesaj JSON lipsa"}), 400

    username = data.get("username", "")
    password = data.get("password", "")

    user = USERS.get(username)
    if not user or user["passwd"] != password:
        return jsonify({"error": "Credentiale invalide"}), 401

    # Cream token-ul JWT; rolul este inclus ca additional_claim
    token = create_access_token(
        identity=username,
        additional_claims={"role": user["role"]}
    )

    # Decodam token-ul pentru a-i obtine JTI-ul si il salvam in store
    from flask_jwt_extended import decode_token
    decoded = decode_token(token)
    jwt_store[decoded["jti"]] = username

    return jsonify({"token": token}), 200


# ─── GET /auth/jwtStore  →  VERIFICA TOKEN ────────────────────────────────────
@app.route("/auth/jwtStore", methods=["GET"])
def verify_token():
    """
    INPUT  : header 'Authorization: Bearer <JWT>'
    OUTPUT : 200 OK + rol utilizator  |  404 Not Found  |  401/422 eroare
    """
    raw_token = extract_bearer_token()
    if raw_token is None:
        return jsonify({"error": "Header Authorization lipsa sau format incorect"}), 401

    # Verificam semnatura si expirarea token-ului
    try:
        verify_jwt_in_request()
    except Exception as e:
        return jsonify({"error": f"Token invalid: {str(e)}"}), 422

    claims = get_jwt()
    jti = claims.get("jti")

    # Verificam daca token-ul se afla in store (nu a fost invalidat prin logout)
    if jti not in jwt_store:
        return jsonify({"error": "Token negasit in sistem (posibil invalidat)"}), 404

    username = get_jwt_identity()
    role = claims.get("role", "guest")

    return jsonify({
        "username": username,
        "role": role,
        "status": "valid"
    }), 200


# ─── DELETE /auth/jwtStore  →  LOGOUT ─────────────────────────────────────────
@app.route("/auth/jwtStore", methods=["DELETE"])
def logout():
    """
    INPUT  : header 'Authorization: Bearer <JWT>'
    OUTPUT : 200 OK  |  404 Not Found  |  422 eroare
    """
    raw_token = extract_bearer_token()
    if raw_token is None:
        return jsonify({"error": "Header Authorization lipsa sau format incorect"}), 401

    try:
        verify_jwt_in_request()
    except Exception as e:
        return jsonify({"error": f"Token invalid: {str(e)}"}), 422

    claims = get_jwt()
    jti = claims.get("jti")

    if jti not in jwt_store:
        return jsonify({"error": "Token negasit in sistem"}), 404

    # Invalidam token-ul scoazandu-l din store
    del jwt_store[jti]

    return jsonify({"message": "Logout realizat cu succes"}), 200


# ─── Exemplu de endpoint protejat (bonus) ─────────────────────────────────────
@app.route("/sensor/data", methods=["GET"])
def sensor_data():
    """
    Endpoint protejat: accesibil doar de owner si admin.
    """
    raw_token = extract_bearer_token()
    if raw_token is None:
        return jsonify({"error": "Autentificare necesara", "redirect": "/auth"}), 401

    try:
        verify_jwt_in_request()
    except Exception:
        return jsonify({"error": "Token invalid", "redirect": "/auth"}), 422

    claims = get_jwt()
    jti = claims.get("jti")

    if jti not in jwt_store:
        return jsonify({"error": "Sesiune expirata", "redirect": "/auth"}), 404

    role = claims.get("role", "guest")

    if role not in ("owner", "admin"):
        return jsonify({"error": "Acces interzis: rol insuficient"}), 403

    # Date fictive senzor
    return jsonify({
        "sensor": "temperatura",
        "value": 23.5,
        "unit": "C",
        "read_by": get_jwt_identity(),
        "role": role
    }), 200


@app.route("/sensor/config", methods=["POST"])
def sensor_config():
    """
    Endpoint protejat: accesibil doar de admin.
    """
    raw_token = extract_bearer_token()
    if raw_token is None:
        return jsonify({"error": "Autentificare necesara", "redirect": "/auth"}), 401

    try:
        verify_jwt_in_request()
    except Exception:
        return jsonify({"error": "Token invalid", "redirect": "/auth"}), 422

    claims = get_jwt()
    jti = claims.get("jti")

    if jti not in jwt_store:
        return jsonify({"error": "Sesiune expirata", "redirect": "/auth"}), 404

    role = claims.get("role", "guest")

    if role != "admin":
        return jsonify({"error": "Acces interzis: doar adminii pot configura senzori"}), 403

    data = request.get_json(silent=True) or {}
    return jsonify({
        "message": "Configuratie actualizata",
        "config": data,
        "updated_by": get_jwt_identity()
    }), 200


# ─── Main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
