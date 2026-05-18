# HTTP Authentication — AsynapRous

Implementation of HTTP authentication for the AsynapRous asyncio HTTP server,
following RFC 2617, RFC 7235, and RFC 6265.

---

## Cách Chạy Nhanh

### 1. Chạy webapp/chat server

```bash
python3 start_sampleapp.py --server-ip 127.0.0.1 --server-port 2026
```

Mở giao diện chat:

```text
http://127.0.0.1:2026/chat.html
```

Tài khoản demo:

```text
user1 / password1
user2 / password2
admin / admin123
```

### 2. Test authentication + hybrid chat

Ở terminal khác:

```bash
python3 test_chat.py
```

Kỳ vọng: tất cả test in `[PASS]`, gồm Basic Auth, cookie session, peer-token, đăng ký peer, channel, DM, notification và chặn giả mạo identity.

### 3. Test thủ công bằng curl

```bash
curl -i -X POST http://127.0.0.1:2026/submit-info
curl -i -X POST http://127.0.0.1:2026/submit-info \
  -u user1:password1 -c cookies.jar
curl -i -X POST http://127.0.0.1:2026/submit-info \
  -b cookies.jar \
  -H "Content-Type: application/json" \
  -d '{"username":"user1","ip":"127.0.0.1","port":2026}'
```

### 4. Chạy proxy + backend tĩnh nếu cần demo phần reverse proxy

Sửa `config/proxy.conf` để trỏ về IP/port local, ví dụ:

```conf
host "127.0.0.1:8080" {
    proxy_pass http://127.0.0.1:9000;
}
```

Chạy backend:

```bash
python3 start_backend.py --server-ip 127.0.0.1 --server-port 9000
```

Chạy proxy ở terminal khác:

```bash
python3 start_proxy.py --server-ip 127.0.0.1 --server-port 8080
```

Kiểm tra:

```bash
curl -i http://127.0.0.1:8080/
```

---

## Authentication Mechanisms

### 1. HTTP Basic Authentication (RFC 2617 / RFC 7235)

The server challenges unauthenticated requests with a `401 Unauthorized` response
containing the `WWW-Authenticate` header (RFC 7235 §3.1):

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic realm="AsynapRous"
```

The browser then prompts the user for credentials and retries with an
`Authorization` header encoding `username:password` in Base64 (RFC 2617 §2):

```
Authorization: Basic dXNlcjE6cGFzc3dvcmQx
```

### 2. Cookie-Based Session (RFC 6265)

On successful credential validation, the server issues a session token via
`Set-Cookie` (RFC 6265 §4.1):

```
HTTP/1.1 200 OK
Set-Cookie: session=ee5811fb...; HttpOnly; Path=/
```

The browser automatically includes the cookie in all subsequent requests
(RFC 6265 §5.4), so no re-authentication is required:

```
Cookie: session=ee5811fb...
```

---

## Auth Flow

```
Incoming request
      │
      ├─ Cookie: session=<token> present?
      │         └─ Yes → lookup SESSIONS → valid → Pass through
      │
      ├─ Authorization: Basic <b64> present?
      │         └─ Yes → decode → validate USERS
      │                   ├─ Valid   → generate session → 200 + Set-Cookie
      │                   └─ Invalid → 401 WWW-Authenticate
      │
      └─ Neither → 401 WWW-Authenticate
```

---

## Implementation


### `daemon/auth.py` — Core Module

| Symbol | RFC | Purpose |
|---|---|---|
| `AUTH_ENABLED` | — | Global toggle (`True`/`False`) |
| `USERS` | — | Credential store `{username: password}` |
| `SESSIONS` | — | Session store `{token: username}` |
| `parse_basic_auth(header)` | RFC 2617 §2 | Decode `Authorization: Basic <b64>` |
| `check_basic_auth(user, pw)` | RFC 2617 §2 | Validate against `USERS` |
| `generate_session_id()` | RFC 6265 | `secrets.token_hex(16)` |
| `check_session_cookie(header)` | RFC 6265 §5.2 | Parse `Cookie:`, lookup `SESSIONS` |
| `make_401_challenge()` | RFC 7235 §3.1 | Build `401 + WWW-Authenticate` bytes |
| `make_login_success(sid)` | RFC 6265 §4.1 | Build `200 + Set-Cookie` bytes |
| `auth_middleware(headers, msg)` | Both | Async coroutine gate |

### `daemon/httpadapter.py` — Middleware Wiring

Inside `handle_client_coroutine`, after request parsing:

```python
if AUTH_ENABLED:
    authenticated, auth_response = await auth_middleware(req.headers, msg_str)
    if not authenticated:
        writer.write(auth_response)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        return
```

### `daemon/request.py` — `prepare_auth()`

Encodes client credentials into the `Authorization` header (RFC 2617 §2):

```python
def prepare_auth(self, auth, url=""):
    if auth:
        username, password = auth
        token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        self.headers["authorization"] = f"Basic {token}"
    self.auth = auth
```

---

## Configuration

```python
# daemon/auth.py

AUTH_ENABLED = True    # set False to bypass auth entirely

USERS = {
    "user1": "password1",
    "admin": "admin123",
}
```

---

## Testing

> **Use incognito/private window** and clear cookies between runs.

### curl

```bash
# Start server
python3 start_sampleapp.py --server-ip 127.0.0.1 --server-port 2126

# 1. No credentials → 401
curl -X PUT http://127.0.0.1:2126/hello -v

# 2. Basic Auth → 200 + Set-Cookie
curl -X PUT http://127.0.0.1:2126/hello -u user1:password1 -c cookies.jar -v

# 3. Cookie session → 200 (no re-auth)
curl -X PUT http://127.0.0.1:2126/hello -b cookies.jar -v
```

### Concurrent (non-blocking verification)

```bash
curl -X PUT http://127.0.0.1:2126/hello -u user1:password1 -c cookies.jar -s

for i in $(seq 1 20); do
  curl -s -o /dev/null -w "%{http_code}\n" -b cookies.jar \
       -X PUT http://127.0.0.1:2126/hello &
done
wait
# Expected: 20 × "200"
```

---

## References

- [RFC 2617](https://www.rfc-editor.org/rfc/rfc2617) — HTTP Basic and Digest Authentication
- [RFC 7235](https://www.rfc-editor.org/rfc/rfc7235) — HTTP/1.1 Authentication
- [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265) — HTTP State Management (Cookies)
