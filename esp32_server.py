"""
Lab 13 - Cod pentru ESP32 (MicroPython)
Suita de servicii RESTful cu protectie JWT pe fiecare endpoint.

Fiecare request catre un endpoint protejat:
  1. Verifica prezenta header-ului Authorization: Bearer <JWT>
  2. Apeleaza serviciul Python pentru validare token + rol
  3. Verifica daca rolul permite actiunea
  4. Redirectioneaza catre /auth daca ceva nu este in regula
"""

import network
import ujson
import usocket as socket

# ─── Configurare ──────────────────────────────────────────────────────────────
WIFI_SSID     = "NumeleReteleiWifi"
WIFI_PASSWORD = "ParolaWifi"

# IP-ul masinii care ruleaza serviciul Python Flask
AUTH_SERVICE_HOST = "192.168.1.100"
AUTH_SERVICE_PORT = 5000

ESP32_PORT = 80

# ─── Conectare WiFi ───────────────────────────────────────────────────────────
def connect_wifi():
    sta = network.WLAN(network.STA_IF)
    sta.active(True)
    if not sta.isconnected():
        print("Conectare la WiFi...")
        sta.connect(WIFI_SSID, WIFI_PASSWORD)
        while not sta.isconnected():
            pass
    print("WiFi conectat:", sta.ifconfig())

# ─── HTTP client minimal (urequests alternativ) ───────────────────────────────
def http_request(host, port, method, path, headers=None, body=None):
    """
    Trimite un request HTTP simplu si returneaza (status_code, response_body).
    """
    addr = socket.getaddrinfo(host, port)[0][-1]
    s = socket.socket()
    s.connect(addr)

    request_line = f"{method} {path} HTTP/1.1\r\n"
    h = f"Host: {host}\r\nConnection: close\r\n"

    if headers:
        for k, v in headers.items():
            h += f"{k}: {v}\r\n"

    if body:
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        h += f"Content-Length: {len(body_bytes)}\r\n"
        h += "\r\n"
        s.send((request_line + h).encode("utf-8"))
        s.send(body_bytes)
    else:
        h += "\r\n"
        s.send((request_line + h).encode("utf-8"))

    response = b""
    while True:
        chunk = s.recv(1024)
        if not chunk:
            break
        response += chunk
    s.close()

    # Separam header-ele de body
    parts = response.split(b"\r\n\r\n", 1)
    header_part = parts[0].decode("utf-8")
    body_part   = parts[1].decode("utf-8") if len(parts) > 1 else ""

    # Extragem status code
    status_line = header_part.split("\r\n")[0]
    status_code = int(status_line.split(" ")[1])

    return status_code, body_part


# ─── Validare token prin serviciul Flask ──────────────────────────────────────
def validate_token(jwt_token):
    """
    Apeleaza GET /auth/jwtStore pe serviciul Python.
    Returneaza (True, rol) daca token-ul e valid, (False, None) altfel.
    """
    headers = {"Authorization": f"Bearer {jwt_token}"}
    try:
        status, body = http_request(
            AUTH_SERVICE_HOST, AUTH_SERVICE_PORT,
            "GET", "/auth/jwtStore",
            headers=headers
        )
        if status == 200:
            data = ujson.loads(body)
            return True, data.get("role", "guest")
        return False, None
    except Exception as e:
        print("Eroare validare token:", e)
        return False, None


# ─── Helper: raspuns HTTP ─────────────────────────────────────────────────────
def send_response(client_sock, status_code, status_text, body_dict):
    body = ujson.dumps(body_dict)
    response = (
        f"HTTP/1.1 {status_code} {status_text}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
        + body
    )
    client_sock.send(response.encode("utf-8"))
    client_sock.close()


def redirect_to_auth(client_sock):
    send_response(client_sock, 401, "Unauthorized", {
        "error": "Autentificare necesara",
        "redirect": f"http://{AUTH_SERVICE_HOST}:{AUTH_SERVICE_PORT}/auth"
    })


# ─── Parser HTTP request minimal ─────────────────────────────────────────────
def parse_request(raw):
    """
    Parseaza un request HTTP brut si returneaza:
    (method, path, headers_dict, body_str)
    """
    lines = raw.split("\r\n")
    method, path, _ = lines[0].split(" ", 2)

    headers = {}
    i = 1
    while i < len(lines) and lines[i] != "":
        key, _, val = lines[i].partition(": ")
        headers[key] = val
        i += 1

    body = "\r\n".join(lines[i+1:]) if i + 1 < len(lines) else ""
    return method, path, headers, body


# ─── Middleware de autorizare ─────────────────────────────────────────────────
def check_auth(req_headers, required_roles):
    """
    Extrage si valideaza JWT-ul din header-ul Authorization.
    Returneaza (True, rol) daca autorizat, (False, motiv) altfel.
    """
    auth_header = req_headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        return False, "Header Authorization lipsa sau format incorect (Bearer)"

    token = auth_header[len("Bearer "):]
    is_valid, role = validate_token(token)

    if not is_valid:
        return False, "Token invalid sau expirat"

    if role not in required_roles:
        return False, f"Rol '{role}' nu are acces. Necesar: {required_roles}"

    return True, role


# ─── Handler-e pentru endpoint-uri ───────────────────────────────────────────
def handle_sensor_data_get(client_sock, headers):
    """
    GET /sensor/data — accesibil de owner si admin
    """
    ok, result = check_auth(headers, required_roles=["owner", "admin"])
    if not ok:
        if "Header Authorization" in result or "invalid" in result:
            redirect_to_auth(client_sock)
        else:
            send_response(client_sock, 403, "Forbidden", {"error": result})
        return

    # Simulam date senzor
    send_response(client_sock, 200, "OK", {
        "sensor": "temperatura",
        "value": 24.1,
        "unit": "C",
        "role": result
    })


def handle_sensor_config_post(client_sock, headers, body):
    """
    POST /sensor/config — accesibil doar de admin
    """
    ok, result = check_auth(headers, required_roles=["admin"])
    if not ok:
        if "Header Authorization" in result or "invalid" in result:
            redirect_to_auth(client_sock)
        else:
            send_response(client_sock, 403, "Forbidden", {"error": result})
        return

    try:
        config = ujson.loads(body) if body else {}
    except Exception:
        config = {}

    send_response(client_sock, 200, "OK", {
        "message": "Configuratie actualizata pe ESP32",
        "config": config,
        "role": result
    })


def handle_public(client_sock):
    """
    GET /  — endpoint public, fara autentificare
    """
    send_response(client_sock, 200, "OK", {
        "message": "ESP32 RESTful API - Lab 13",
        "endpoints": [
            "GET  /sensor/data   (owner, admin)",
            "POST /sensor/config (admin only)"
        ]
    })


# ─── Server principal ─────────────────────────────────────────────────────────
def start_server():
    connect_wifi()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("", ESP32_PORT))
    srv.listen(5)
    print(f"ESP32 server pornit pe portul {ESP32_PORT}")

    while True:
        client, addr = srv.accept()
        print("Conexiune noua de la:", addr)

        try:
            raw = client.recv(2048).decode("utf-8")
            if not raw:
                client.close()
                continue

            method, path, headers, body = parse_request(raw)
            print(f"  {method} {path}")

            # ── Routing ──────────────────────────────────────────────────────
            if path == "/" and method == "GET":
                handle_public(client)

            elif path == "/sensor/data" and method == "GET":
                handle_sensor_data_get(client, headers)

            elif path == "/sensor/config" and method == "POST":
                handle_sensor_config_post(client, headers, body)

            else:
                send_response(client, 404, "Not Found", {"error": "Endpoint negasit"})

        except Exception as e:
            print("Eroare procesare request:", e)
            try:
                send_response(client, 500, "Internal Server Error", {"error": str(e)})
            except Exception:
                client.close()


# ─── Entry point ──────────────────────────────────────────────────────────────
start_server()
