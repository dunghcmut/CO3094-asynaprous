#
# Copyright (C) 2026 pdnguyen of HCMC University of Technology VNU-HCM.
# All rights reserved.
# This file is part of the CO3093/CO3094 course.
#
# AsynapRous release
#
# The authors hereby grant to Licensee personal permission to use
# and modify the Licensed Source Code for the sole purpose of studying
# while attending the course
#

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

# ---------------------------------------------------------------------------
# Toggle — set False to bypass authentication entirely
# ---------------------------------------------------------------------------
AUTH_ENABLED = True

# ---------------------------------------------------------------------------
# Credential store  {username: password}
# Extend this dict to add more users.
# ---------------------------------------------------------------------------
USERS = {
    "user1": "password1",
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
    """
    Parse a ``Cookie:`` header value and look up the ``session`` token in
    :data:`SESSIONS`.

    Per RFC 6265 §5.2 the Cookie header contains semicolon-separated
    ``name=value`` pairs.

    :param cookie_header: Full value of the Cookie header,
                          e.g. ``"session=abc123; lang=en"``.
    :returns: ``username`` if the session is valid, ``None`` otherwise.
    :rtype: str or None
    """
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
    """
    Build a ``401 Unauthorized`` HTTP response that challenges the client
    with HTTP Basic Authentication per RFC 7235 §3.1 and RFC 2617 §2.

    The ``WWW-Authenticate`` header field is set to:
        ``Basic realm="AsynapRous"``

    :returns: Encoded HTTP response bytes.
    :rtype: bytes
    """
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
def make_login_success(session_id):
    """
    Build a ``200 OK`` HTTP response that plants a session cookie in the
    browser per RFC 6265 §4.1.

    The ``Set-Cookie`` header is:
        ``session=<session_id>; HttpOnly; Path=/``

    * ``HttpOnly`` — prevents JavaScript access (XSS mitigation).
    * ``Path=/``   — cookie is sent with all requests to this origin.

    :param session_id: The session token returned by :func:`generate_session_id`.
    :returns: Encoded HTTP response bytes.
    :rtype: bytes
    """
    body = b"Login successful"
    response = (
        "HTTP/1.1 200 OK\r\n"
        "Set-Cookie: session={}; HttpOnly; Path=/\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: {}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).format(session_id, len(body)).encode("utf-8") + body
    return response


# ---------------------------------------------------------------------------
# Middleware — async coroutine gate
# ---------------------------------------------------------------------------
async def auth_middleware(req_headers, raw_msg):
    """
    Async authentication middleware coroutine.

    Called once per incoming request **before** the main request handler.
    It implements both authentication mechanisms in priority order:

    1. **Cookie check (RFC 6265)** — if a valid ``session`` cookie is present
       the request proceeds immediately (no credential re-prompt).
    2. **Basic Auth (RFC 2617 / 7235)** — if no valid session cookie exists,
       the ``Authorization`` header is decoded and validated.  On success a
       new session is created and a ``Set-Cookie`` response is returned so the
       browser stores the token for future requests.
    3. **Challenge** — if neither mechanism provides valid credentials,
       a ``401 Unauthorized`` with ``WWW-Authenticate`` is returned and the
       request is blocked.

    :param req_headers: Parsed request headers dict (keys lowercased).
    :param raw_msg: Raw request string (unused but available for logging).
    :returns: ``(authenticated, response_bytes)`` where ``authenticated`` is
              ``True`` when the request should proceed, and ``response_bytes``
              is the bytes to write when it should not (or ``None``).
    :rtype: tuple[bool, bytes or None]
    """

    # --- Step 1: Cookie session check (RFC 6265) ---
    cookie_header = req_headers.get("cookie", "")
    username = check_session_cookie(cookie_header)
    if username:
        print("[Auth] Session cookie valid for user '{}'".format(username))
        return True, None

    # --- Step 2: Basic Auth check (RFC 2617 / RFC 7235) ---
    authorization = req_headers.get("authorization", "")
    username, password = parse_basic_auth(authorization)

    if username and check_basic_auth(username, password):
        # Credentials valid — issue session cookie (RFC 6265 §4.1)
        session_id = generate_session_id()
        SESSIONS[session_id] = username
        print("[Auth] Basic Auth success for user '{}', session={}".format(
            username, session_id))
        # Return Set-Cookie response; caller will forward it and close.
        # The next request from the browser will carry the cookie.
        response = make_login_success(session_id)
        return False, response  # Close this connection; browser will retry with cookie

    # --- Step 3: No valid credentials — issue 401 challenge (RFC 7235 §3.1) ---
    print("[Auth] No valid credentials — sending 401 challenge")
    return False, make_401_challenge()
