"""Quick test for chat API endpoints using raw sockets (bypasses PowerShell issues).

This test verifies all fixes:
  1. P2P peer token auth bypass (no 401 on internal requests)
  2. Session-bound identity enforcement (403 on mismatch)
  3. DM channel auto-creation
  4. Channel filtering by user membership
  5. Notifications working
"""
import socket
import json
import time
import base64

SERVER = ("127.0.0.1", 2026)

# Internal peer token (must match daemon/auth.py)
PEER_TOKEN = "asynaprous-peer-secret-2026"


def send_request(method, path, body_dict=None, cookie=None, peer_token=None):
    """Send a raw HTTP request and return the response."""
    body_str = json.dumps(body_dict) if body_dict else ""
    
    headers = "{} {} HTTP/1.1\r\n".format(method, path)
    headers += "Host: {}:{}\r\n".format(*SERVER)
    headers += "Content-Type: application/json\r\n"
    headers += "Content-Length: {}\r\n".format(len(body_str))
    if cookie:
        headers += "Cookie: session={}\r\n".format(cookie)
    if peer_token:
        headers += "X-Peer-Token: {}\r\n".format(peer_token)
    headers += "Connection: close\r\n"
    headers += "\r\n"
    
    raw = headers + body_str
    
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(SERVER)
    s.sendall(raw.encode("utf-8"))
    
    response = b""
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk:
                break
            response += chunk
        except socket.timeout:
            break
    s.close()
    
    resp_str = response.decode("utf-8", errors="replace")
    # Split headers and body
    if "\r\n\r\n" in resp_str:
        resp_headers, resp_body = resp_str.split("\r\n\r\n", 1)
    else:
        resp_headers, resp_body = resp_str, ""
    
    return resp_headers, resp_body

def extract_cookie(resp_headers):
    for line in resp_headers.split("\r\n"):
        if line.lower().startswith("set-cookie:"):
            parts = line.split("session=", 1)
            if len(parts) > 1:
                return parts[1].split(";")[0].strip()
    return None

def assert_check(name, condition, detail=""):
    if condition:
        print("  [PASS] {}".format(name))
    else:
        print("  [FAIL] {} — {}".format(name, detail))

def login_basic(username, password):
    auth_token = base64.b64encode("{}:{}".format(username, password).encode("utf-8")).decode("ascii")
    headers_raw = "POST /submit-info HTTP/1.1\r\n"
    headers_raw += "Host: 127.0.0.1:2026\r\n"
    headers_raw += "Authorization: Basic {}\r\n".format(auth_token)
    headers_raw += "Content-Type: application/json\r\n"
    headers_raw += "Content-Length: 0\r\n"
    headers_raw += "Connection: close\r\n"
    headers_raw += "\r\n"

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(SERVER)
    s.sendall(headers_raw.encode("utf-8"))
    resp = b""
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
        except socket.timeout:
            break
    s.close()
    return resp.decode("utf-8", errors="replace")

# ============ TEST 1: Login with Basic Auth ============
print("=" * 60)
print("TEST 1: Login with Basic Auth (get session cookie)")
print("=" * 60)

resp_str = login_basic("user1", "password1")
print(resp_str[:200])
session_cookie = extract_cookie(resp_str)
print("Session cookie:", session_cookie)
assert_check("Got session cookie", session_cookie is not None)
print()

if not session_cookie:
    print("ERROR: No session cookie received!")
    exit(1)

# ============ TEST 2: Submit Info (user1 registers as user1) ============
print("=" * 60)
print("TEST 2: POST /submit-info (peer registration as user1)")
print("=" * 60)
h, b = send_request("POST", "/submit-info", 
    {"username": "user1", "ip": "127.0.0.1", "port": 2026},
    cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("Registration successful", data.get("status") == "registered")
assert_check("Username is user1", data.get("username") == "user1")
print()

# ============ TEST 3: Identity enforcement — 403 on mismatch ============
print("=" * 60)
print("TEST 3: POST /submit-info (identity mismatch -> 403)")
print("=" * 60)
h, b = send_request("POST", "/submit-info",
    {"username": "alice", "ip": "127.0.0.1", "port": 2026},
    cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("Forbidden on mismatch", "Forbidden" in data.get("error", ""))
print()

# ============ TEST 4: Peer token auth bypass ============
print("=" * 60)
print("TEST 4: POST /peer-receive with X-Peer-Token (no 401)")
print("=" * 60)
h, b = send_request("POST", "/peer-receive",
    {"from": "alice", "text": "Hello via P2P!", "channel": "general", "time": time.time()},
    peer_token=PEER_TOKEN)
print("Response:", b)
data = json.loads(b)
assert_check("Peer token accepted (no 401)", data.get("status") == "received")
assert_check("Not 401", "401" not in b)
print()

# ============ TEST 5: Get peer list ============
print("=" * 60)
print("TEST 5: GET /get-list (peer discovery)")
print("=" * 60)
h, b = send_request("GET", "/get-list", cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("Has peers", data.get("count", 0) >= 1)
print()

# ============ TEST 6: Join channels ============
print("=" * 60)
print("TEST 6: POST /add-list (join channels)")
print("=" * 60)
h, b = send_request("POST", "/add-list",
    {"username": "user1", "channel": "dev-team"},
    cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("Joined dev-team", data.get("status") == "joined")

h, b = send_request("POST", "/add-list",
    {"username": "user1", "channel": "general"},
    cookie=session_cookie)
assert_check("Joined general", json.loads(b).get("status") == "joined")
print()

# ============ TEST 6B: Channel invite/accept permissions ============
print("=" * 60)
print("TEST 6B: Channel invite/accept permissions")
print("=" * 60)
invite_channel = "invite-test-{}".format(int(time.time() * 1000))
h, b = send_request("POST", "/add-list",
    {"username": "user1", "channel": invite_channel},
    cookie=session_cookie)
data = json.loads(b)
assert_check("Owner created invite channel", data.get("status") == "joined" and data.get("owner") == "user1")

resp_str_user2 = login_basic("user2", "password2")
session_cookie_user2 = extract_cookie(resp_str_user2)
assert_check("Got user2 session cookie", session_cookie_user2 is not None)

h, b = send_request("POST", "/submit-info",
    {"username": "user2", "ip": "127.0.0.1", "port": 2026},
    cookie=session_cookie_user2)
assert_check("User2 registered", json.loads(b).get("status") == "registered")

h, b = send_request("POST", "/add-list",
    {"username": "user2", "channel": invite_channel},
    cookie=session_cookie_user2)
data = json.loads(b)
assert_check("User2 blocked before invite", "invite" in data.get("error", "").lower())

h, b = send_request("POST", "/channel-invite",
    {"username": "user2", "channel": invite_channel, "invitee": "bob"},
    cookie=session_cookie_user2)
data = json.loads(b)
assert_check("Non-owner cannot invite", "Only the channel owner" in data.get("error", ""))

h, b = send_request("POST", "/channel-invite",
    {"username": "user1", "channel": invite_channel, "invitee": "user2"},
    cookie=session_cookie)
data = json.loads(b)
assert_check("Owner invited user2", data.get("status") == "invited")

h, b = send_request("POST", "/add-list",
    {"username": "user2", "channel": invite_channel},
    cookie=session_cookie_user2)
data = json.loads(b)
assert_check("Invited user2 accepted", data.get("status") == "joined" and "user2" in data.get("members", []))
print()

# ============ TEST 7: List channels (only user's channels) ============
print("=" * 60)
print("TEST 7: GET /channels (filtered by user membership)")
print("=" * 60)
h, b = send_request("GET", "/channels", cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
channel_names = list(data.get("channels", {}).keys())
assert_check("general in channels", "general" in channel_names)
assert_check("dev-team in channels", "dev-team" in channel_names)
print()

# ============ TEST 8: Broadcast message ============
print("=" * 60)
print("TEST 8: POST /broadcast-peer (store message)")
print("=" * 60)
h, b = send_request("POST", "/broadcast-peer",
    {"from": "user1", "channel": "general", "message": "Hello everyone!"},
    cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("Broadcast successful", data.get("status") == "broadcasted")
print()

# ============ TEST 9: Get channel messages ============
print("=" * 60)
print("TEST 9: POST /channel-messages")
print("=" * 60)
h, b = send_request("POST", "/channel-messages",
    {"channel": "general"},
    cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("Has messages", len(data.get("messages", [])) > 0)
print()

# ============ TEST 10: Register second peer with peer token ============
print("=" * 60)
print("TEST 10: Register second peer (bob) via peer token")
print("=" * 60)
h, b = send_request("POST", "/submit-info",
    {"username": "bob", "ip": "127.0.0.1", "port": 3026},
    peer_token=PEER_TOKEN)
print("Response:", b)
data = json.loads(b)
assert_check("Bob registered", data.get("status") == "registered")
print()

# ============ TEST 11: Send direct message — DM channel auto-creation ============
print("=" * 60)
print("TEST 11: POST /send-peer (DM + auto channel)")
print("=" * 60)
h, b = send_request("POST", "/send-peer",
    {"from": "user1", "to": "bob", "message": "Hey Bob!"},
    cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("DM sent", data.get("status") == "sent")
dm_ch = data.get("channel", "")
assert_check("DM channel created", dm_ch.startswith("dm:"))
assert_check("DM channel deterministic", dm_ch == "dm:bob:user1")
print()

# ============ TEST 12: Notifications for bob ============
print("=" * 60)
print("TEST 12: POST /notifications (bob should have notifs)")
print("=" * 60)
h, b = send_request("POST", "/notifications",
    {"username": "bob"},
    peer_token=PEER_TOKEN)
print("Response:", b)
data = json.loads(b)
notifs = data.get("notifications", [])
assert_check("Bob has notifications", len(notifs) > 0)
if notifs:
    assert_check("Notification from user1", any(n.get("from") == "user1" for n in notifs))
print()

# ============ TEST 13: Identity enforcement on broadcast ============
print("=" * 60)
print("TEST 13: POST /broadcast-peer (identity mismatch -> 403)")
print("=" * 60)
h, b = send_request("POST", "/broadcast-peer",
    {"from": "alice", "channel": "general", "message": "impersonation!"},
    cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
assert_check("Forbidden on broadcast mismatch", "Forbidden" in data.get("error", ""))
print()

# ============ TEST 14: Channels show DM channel for user1 ============
print("=" * 60)
print("TEST 14: GET /channels (DM channel visible)")
print("=" * 60)
h, b = send_request("GET", "/channels", cookie=session_cookie)
print("Response:", b)
data = json.loads(b)
channel_names = list(data.get("channels", {}).keys())
assert_check("DM channel in user1 channels", "dm:bob:user1" in channel_names)
print()

print("=" * 60)
print("ALL TESTS COMPLETED")
print("=" * 60)
