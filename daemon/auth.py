"""
daemon.auth
~~~~~~~~~~~

This module implements HTTP authentication middleware for the AsynapRous server.

Two mechanisms are provided:

1. HTTP Basic Authentication — RFC 2617 / RFC 7235
   The server challenges the client with:
       WWW-Authenticate: Basic realm="AsynapRous"
   The client responds with:
       Authorization: Basic <base64(username:password)>

2. Cookie-based session — RFC 6265
   On successful Basic-Auth login, the server issues a session token via:
       Set-Cookie: session=<token>; HttpOnly; Path=/
   Subsequent requests present the cookie and bypass Basic-Auth re-challenge:
       Cookie: session=<token>

Toggle:
   Set AUTH_ENABLED = False to disable all authentication checks globally.
"""

import base64
import secrets
import os

# ---------------------------------------------------------------------------
# Toggle - set False to bypass authentication entirely
# ---------------------------------------------------------------------------
AUTH_ENABLED = True

# ---------------------------------------------------------------------------
# Internal peer-to-peer token for service-mesh authentication
# Read from environment variable with hardcoded fallback for demo.
# ---------------------------------------------------------------------------
DEFAULT_PEER_TOKEN = "asynaprous-peer-secret-2026"
PEER_TOKEN = os.getenv("ASYNAPROUS_PEER_TOKEN", DEFAULT_PEER_TOKEN)

# ---------------------------------------------------------------------------
# Credential store  {username: password}
# Extend this dict to add more users.
# ---------------------------------------------------------------------------
USERS = {
    "user1": "password1",
    "user2": "password2",
    "admin": "admin123",
}

# ---------------------------------------------------------------------------
# Session store  {session_id: username}
# In-memory only; cleared on server restart.
# ---------------------------------------------------------------------------
SESSIONS = {}


# ---------------------------------------------------------------------------
# Helper — RFC 2617 §2: decode Authorization header
# ---------------------------------------------------------------------------
def parse_basic_auth(authorization_header):
    """
    Decode an ``Authorization: Basic <credentials>`` header value.

    Per RFC 2617 §2, credentials are base64(username ":" password).

    :param authorization_header: Full value of the Authorization header,
                                 e.g. ``"Basic dXNlcjE6cGFzc3dvcmQx"``.
    :returns: ``(username, password)`` tuple, or ``(None, None)`` on failure.
    :rtype: tuple
    """
    try:
        if not authorization_header:
            return None, None
        scheme, _, encoded = authorization_header.partition(" ")
        if scheme.strip().lower() != "basic":
            return None, None
        decoded = base64.b64decode(encoded.strip()).decode("utf-8")
        username, _, password = decoded.partition(":")
        return username, password
    except Exception as exc:
        print("[Auth] parse_basic_auth error: {}".format(exc))
        return None, None


# ---------------------------------------------------------------------------
# Helper — validate credentials
# ---------------------------------------------------------------------------
def check_basic_auth(username, password):
    """
    Validate ``username`` / ``password`` against the :data:`USERS` store.

    :param username: Supplied username string.
    :param password: Supplied password string.
    :returns: ``True`` if the pair matches a known user, ``False`` otherwise.
    :rtype: bool
    """
    return USERS.get(username) == password


# ---------------------------------------------------------------------------
# Helper — RFC 6265 §4.1: session token generation
# ---------------------------------------------------------------------------
def generate_session_id():
    """
    Generate a cryptographically random session token.

    :returns: A 32-character hex string suitable for use as a session ID.
    :rtype: str
    """
    return secrets.token_hex(16)


# ---------------------------------------------------------------------------
# Helper — RFC 6265 §5.2: parse Cookie header for session token
# ---------------------------------------------------------------------------
def check_session_cookie(cookie_header):
    if not cookie_header:
        return None
    for pair in cookie_header.split(";"):
        pair = pair.strip()
        if "=" in pair:
            name, _, value = pair.partition("=")
            if name.strip() == "session":
                return SESSIONS.get(value.strip())
    return None


# ---------------------------------------------------------------------------
# Response builder — RFC 7235 §3.1: 401 Unauthorized challenge
# ---------------------------------------------------------------------------
def make_401_challenge():
    body = b"401 Unauthorized"
    response = (
        "HTTP/1.1 401 Unauthorized\r\n"
        "WWW-Authenticate: Basic realm=\"AsynapRous\"\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: {}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).format(len(body)).encode("utf-8") + body
    return response


# ---------------------------------------------------------------------------
# Response builder — RFC 6265 §4.1: Set-Cookie on successful login
# ---------------------------------------------------------------------------
def make_login_success(session_id, redirect_path="/"):
    body = b"Login successful"
    response = (
        "HTTP/1.1 302 Found\r\n"
        "Set-Cookie: session={}; HttpOnly; Path=/\r\n"
        "Location: {}\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: {}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).format(session_id, redirect_path, len(body)).encode("utf-8") + body
    return response


# ---------------------------------------------------------------------------
# Middleware — async coroutine gate
# ---------------------------------------------------------------------------
async def auth_middleware(req_headers, raw_msg):
    """
    Returns a 3-tuple ``(authenticated, response_bytes, username)``.

    * ``authenticated`` - True if the request may proceed.
    * ``response_bytes`` - a raw HTTP response to send back when
      authentication fails (or a Set-Cookie redirect on first login).
    * ``username`` - the identity string tied to this request.
      For internal peer traffic the sentinel ``"__peer__"`` is returned.
    """

    # --- Step 0: Internal peer token check ---
    peer_token = req_headers.get("x-peer-token", "")
    if PEER_TOKEN and peer_token == PEER_TOKEN:
        print("[Auth] Internal peer token valid")
        return True, None, "__peer__"

    # --- Step 1: Cookie session check (RFC 6265) ---
    cookie_header = req_headers.get("cookie", "")
    username = check_session_cookie(cookie_header)
    if username:
        print("[Auth] Session cookie valid for user '{}'".format(username))
        return True, None, username

    # --- Step 2: Basic Auth check (RFC 2617 / RFC 7235) ---
    authorization = req_headers.get("authorization", "")
    username, password = parse_basic_auth(authorization)

    if username and check_basic_auth(username, password):
        # Extract path from raw_msg
        lines = raw_msg.split('\n')
        path = '/'
        if lines:
            parts = lines[0].split(' ')
            if len(parts) >= 2:
                path = parts[1]

        # Credentials valid - issue session cookie (RFC 6265 S4.1)
        session_id = generate_session_id()
        SESSIONS[session_id] = username
        print("[Auth] Basic Auth success for user '{}', session={}".format(
            username, session_id))
        # Return Set-Cookie response; caller will forward it and close.
        # The next request from the browser will carry the cookie.
        response = make_login_success(session_id, path)
        return False, response, username  # Close this connection; browser will retry with cookie

    # --- Step 3: No valid credentials - issue 401 challenge (RFC 7235 S3.1) ---
    print("[Auth] No valid credentials - sending 401 challenge")
    return False, make_401_challenge(), None
