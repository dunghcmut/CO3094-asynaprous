#
# apps.chat_helper
# ~~~~~~~~~~~~~~~~~
#
# This helper module implements the hybrid chat application logic
# (client-server tracker + peer-to-peer communication) as a
# self-contained module that can be toggled on/off from sampleapp.py.
#
# Usage from sampleapp.py:
#
#     ENABLE_CHAT = True
#     if ENABLE_CHAT:
#         from apps.chat_helper import register_chat_routes
#         register_chat_routes(app)
#

import asyncio
import json
import os
import time
import hashlib

# ---------------------------------------------------------------------------
# Internal peer-to-peer authentication token (shared with daemon/auth.py)
# ---------------------------------------------------------------------------
DEFAULT_PEER_TOKEN = "asynaprous-peer-secret-2026"
PEER_TOKEN = os.getenv("ASYNAPROUS_PEER_TOKEN", DEFAULT_PEER_TOKEN)


# ================================================================
# DATA STORES — In-memory state for tracker and chat
# ================================================================

# Tracker: registered peers {username: {"ip", "port", "online", "joined_at"}}
peer_registry = {}

# Channels:
# {channel_name: {"owner": username, "members": set(), "invites": set(), "messages": [msg_obj]}}
channels = {
    "general": {"owner": "", "members": set(), "invites": set(), "messages": []}
}

# Long-polling subscribers per channel: {channel_name: [asyncio.Future]}
channel_subscribers = {}

# Notification queues per user: {username: [notification_dict]}
notifications = {}

# Backward-compatible simple chat subscribers
chat_subscribers = []

# Message deduplication: set of seen message IDs.
# Prevents duplicate storage when peers share the same server process.
_seen_msg_ids = set()

# Maximum number of tracked message IDs (prevent unbounded memory growth)
_MAX_SEEN_IDS = 10000


# ================================================================
# HELPER — Identity enforcement (per user's requirement)
# ================================================================

def enforce_identity(headers, body_dict, field="username"):
    """
    Enforce that the identity field in the request body matches the
    authenticated user from the session.

    Rules (per user specification):
      * If the body does NOT contain the field → fill it from x-auth-user.
      * If the body contains the field AND it differs from x-auth-user
        → return a 403 Forbidden error.
      * Internal peer traffic (x-auth-user == "__peer__") bypasses the check.

    :param headers: parsed request headers dict.
    :param body_dict: parsed JSON body dict (will be mutated in-place).
    :param field: name of the identity field to check (default "username").
    :returns: None on success, or an encoded 403 response bytes on failure.
    """
    auth_user = headers.get("x-auth-user", "")
    if auth_user == "__peer__":
        return None  # Internal peer traffic — skip check

    body_value = body_dict.get(field, "")
    if not body_value:
        # Field missing → fill from authenticated user
        body_dict[field] = auth_user
    elif body_value != auth_user:
        # Mismatch → 403 Forbidden
        err = json.dumps({
            "error": "Forbidden: authenticated as '{}' but body claims '{}'".format(
                auth_user, body_value)
        }).encode("utf-8")
        return err
    return None


def enforce_identity_from(headers, body_dict):
    """Same as enforce_identity but checks the 'from' field."""
    return enforce_identity(headers, body_dict, field="from")


def generate_msg_id(from_user, text, timestamp):
    """
    Generate a deterministic, unique message ID from content.
    Uses SHA-256 hash of (from + text + timestamp) truncated to 16 hex chars.
    """
    raw = "{}:{}:{}".format(from_user, text, timestamp)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def register_msg_id(msg_id):
    """Register a message ID as seen. Evicts oldest entries if over limit."""
    if len(_seen_msg_ids) >= _MAX_SEEN_IDS:
        # Simple eviction: clear half the set
        to_remove = list(_seen_msg_ids)[:_MAX_SEEN_IDS // 2]
        for mid in to_remove:
            _seen_msg_ids.discard(mid)
    _seen_msg_ids.add(msg_id)


def ensure_channel_shape(channel_name):
    """Keep older in-memory channel records compatible with the invite model."""
    info = channels[channel_name]
    if "members" not in info:
        info["members"] = set()
    if "messages" not in info:
        info["messages"] = []
    if "owner" not in info:
        info["owner"] = ""
    if "invites" not in info:
        info["invites"] = set()
    return info


def create_channel(channel_name, owner):
    channels[channel_name] = {
        "owner": owner,
        "members": set(),
        "invites": set(),
        "messages": []
    }
    return channels[channel_name]


# ================================================================
# HELPER — Async P2P HTTP client using asyncio streams (coroutine)
# ================================================================

async def send_to_peer_async(host, port, method, path, body_str=""):
    """
    Send an HTTP request to another peer's AsynapRous server
    using asyncio.open_connection (coroutine-based non-blocking I/O).

    The request includes the X-Peer-Token header so that the
    receiving peer's auth middleware allows the request through
    without requiring a browser session cookie.

    :param host: Target peer IP address.
    :param port: Target peer port number.
    :param method: HTTP method (GET, POST, PUT).
    :param path: URL path on the target peer.
    :param body_str: Request body as a string.
    :returns: Response body string from the peer.
    """
    try:
        reader, writer = await asyncio.open_connection(host, int(port))

        request_line = "{} {} HTTP/1.1\r\n".format(method, path)
        hdrs = (
            "Host: {}:{}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: {}\r\n"
            "X-Peer-Token: {}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).format(host, port, len(body_str), PEER_TOKEN)
        raw_request = request_line + hdrs + body_str

        writer.write(raw_request.encode("utf-8"))
        await writer.drain()

        response = await reader.read(4096)
        writer.close()
        await writer.wait_closed()

        resp_str = response.decode("utf-8", errors="replace")
        if "\r\n\r\n" in resp_str:
            return resp_str.split("\r\n\r\n", 1)[1]
        return resp_str
    except Exception as exc:
        print("[ChatHelper] send_to_peer_async error: {}".format(exc))
        return json.dumps({"error": str(exc)})


# ================================================================
# ROUTE REGISTRATION
# ================================================================

def register_chat_routes(app):
    """
    Register all chat-related routes on the given AsynapRous app instance.
    This keeps sampleapp.py clean — it only needs to call this function.
    """

    # ================================================================
    # TRACKER / CLIENT-SERVER PARADIGM APIs
    # ================================================================

    @app.route('/submit-info', methods=['POST'])
    async def submit_info(headers, body):
        """
        Peer registration — a new peer submits its IP, port, and username
        to the centralized server (tracker).

        Expected body: {"username": "...", "ip": "...", "port": ...}
        """
        print("[ChatHelper] /submit-info received: {}".format(body))
        try:
            data = json.loads(body)

            # --- Identity enforcement ---
            violation = enforce_identity(headers, data, field="username")
            if violation:
                return violation

            username = data.get("username", "")
            ip = data.get("ip", "")
            port = data.get("port", 0)

            if not username or not ip or not port:
                return json.dumps({"error": "Missing username, ip, or port"}).encode("utf-8")

            peer_registry[username] = {
                "ip": ip,
                "port": int(port),
                "online": True,
                "joined_at": time.time()
            }

            if username not in notifications:
                notifications[username] = []

            # Auto-join general channel removed per user requirements

            result = {
                "status": "registered",
                "username": username,
                "message": "Peer {} registered at {}:{}".format(username, ip, port)
            }
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    @app.route('/get-list', methods=['GET'])
    async def get_list(headers, body):
        """
        Peer discovery — return the current list of active peers
        maintained by the tracker.
        """
        print("[ChatHelper] /get-list requested")
        peer_list = []
        for username, info in peer_registry.items():
            if info.get("online", False):
                peer_list.append({
                    "username": username,
                    "ip": info["ip"],
                    "port": info["port"]
                })

        result = {"peers": peer_list, "count": len(peer_list)}
        return json.dumps(result).encode("utf-8")

    @app.route('/add-list', methods=['POST'])
    async def add_list(headers, body):
        """
        Add a user to a channel. Creates the channel if it does not exist.

        Expected body: {"username": "...", "channel": "..."}
        """
        print("[ChatHelper] /add-list received: {}".format(body))
        try:
            data = json.loads(body)

            # --- Identity enforcement ---
            violation = enforce_identity(headers, data, field="username")
            if violation:
                return violation

            username = data.get("username", "")
            channel_name = data.get("channel", "general")

            if channel_name.startswith("dm:"):
                return json.dumps({"error": "Forbidden: Cannot join a DM channel manually"}).encode("utf-8")

            if not username:
                return json.dumps({"error": "Missing username"}).encode("utf-8")

            if channel_name not in channels:
                channel = create_channel(channel_name, username)
            else:
                channel = ensure_channel_shape(channel_name)
                if not channel["owner"]:
                    channel["owner"] = username
                elif username not in channel["members"] and username not in channel["invites"]:
                    return json.dumps({
                        "error": "Forbidden: You need an invite from the channel owner to join"
                    }).encode("utf-8")

            channel["invites"].discard(username)
            channel["members"].add(username)

            # Notify existing channel members about the accepted join
            notify_msg = {
                "type": "join",
                "channel": channel_name,
                "username": username,
                "time": time.time()
            }
            for member in channel["members"]:
                if member != username:
                    if member not in notifications:
                        notifications[member] = []
                    notifications[member].append(notify_msg)

            result = {
                "status": "joined",
                "channel": channel_name,
                "owner": channel["owner"],
                "members": list(channel["members"])
            }
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    @app.route('/channel-invite', methods=['POST'])
    async def channel_invite(headers, body):
        """
        Invite a user to a channel.

        Only the channel owner can invite. The invited user can then accept by
        calling /add-list with their own username and the channel name.

        Expected body: {"username": "...", "channel": "...", "invitee": "..."}
        """
        print("[ChatHelper] /channel-invite received: {}".format(body))
        try:
            data = json.loads(body)

            violation = enforce_identity(headers, data, field="username")
            if violation:
                return violation

            owner = data.get("username", "")
            channel_name = data.get("channel", "")
            invitee = data.get("invitee", "") or data.get("to", "")

            if not owner or not channel_name or not invitee:
                return json.dumps({"error": "Missing username, channel, or invitee"}).encode("utf-8")
            if channel_name.startswith("dm:"):
                return json.dumps({"error": "Forbidden: Cannot invite users to a DM channel"}).encode("utf-8")
            if channel_name not in channels:
                return json.dumps({"error": "Channel not found"}).encode("utf-8")

            channel = ensure_channel_shape(channel_name)
            if channel["owner"] != owner:
                return json.dumps({"error": "Forbidden: Only the channel owner can invite users"}).encode("utf-8")
            if invitee in channel["members"]:
                return json.dumps({"error": "{} is already a member".format(invitee)}).encode("utf-8")

            channel["invites"].add(invitee)
            if invitee not in notifications:
                notifications[invitee] = []
            notifications[invitee].append({
                "type": "channel-invite",
                "from": owner,
                "channel": channel_name,
                "time": time.time()
            })

            return json.dumps({
                "status": "invited",
                "channel": channel_name,
                "invitee": invitee,
                "invites": list(channel["invites"])
            }).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    # ================================================================
    # PEER-TO-PEER PARADIGM APIs
    # ================================================================

    @app.route('/connect-peer', methods=['POST'])
    async def connect_peer(headers, body):
        """
        Connection setup — initiate a P2P connection to another peer.
        Uses the tracker registry to resolve the target peer address,
        then sends a connection request directly via asyncio streams.

        Expected body: {"from": "...", "to": "..."}
        """
        print("[ChatHelper] /connect-peer received: {}".format(body))
        try:
            data = json.loads(body)

            # --- Identity enforcement ---
            violation = enforce_identity_from(headers, data)
            if violation:
                return violation

            from_user = data.get("from", "")
            to_user = data.get("to", "")

            if not from_user or not to_user:
                return json.dumps({"error": "Missing from or to"}).encode("utf-8")

            target = peer_registry.get(to_user)
            if not target or not target.get("online"):
                return json.dumps({"error": "Peer {} not found or offline".format(to_user)}).encode("utf-8")

            # Build the connection request payload
            connect_msg = json.dumps({
                "type": "connect-request",
                "from": from_user,
                "ip": peer_registry.get(from_user, {}).get("ip", ""),
                "port": peer_registry.get(from_user, {}).get("port", 0)
            })

            # Send directly to the target peer (P2P via coroutine)
            response = await send_to_peer_async(
                target["ip"], target["port"],
                "POST", "/peer-incoming",
                connect_msg
            )

            result = {
                "status": "connected",
                "from": from_user,
                "to": to_user,
                "target_ip": target["ip"],
                "target_port": target["port"],
                "peer_response": response
            }
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")
        except Exception as exc:
            return json.dumps({"error": str(exc)}).encode("utf-8")

    @app.route('/broadcast-peer', methods=['POST'])
    async def broadcast_peer(headers, body):
        """
        Broadcast — store a channel message in history and wake
        long-polling subscribers.

        In the true P2P model the *frontend* sends messages directly
        to each peer.  This endpoint only persists the message on the
        tracker/server and wakes any long-polling subscribers.

        Expected body: {"from": "...", "channel": "...", "message": "..."}
        """
        print("[ChatHelper] /broadcast-peer received: {}".format(body))
        try:
            data = json.loads(body)

            # --- Identity enforcement ---
            violation = enforce_identity_from(headers, data)
            if violation:
                return violation

            from_user = data.get("from", "")
            channel_name = data.get("channel", "general")
            message = data.get("message", "")

            if not from_user or not message:
                return json.dumps({"error": "Missing from or message"}).encode("utf-8")
            if channel_name not in channels:
                return json.dumps({"error": "Channel not found"}).encode("utf-8")

            channel = ensure_channel_shape(channel_name)
            auth_user = headers.get("x-auth-user", "")
            if auth_user != "__peer__" and from_user not in channel["members"]:
                return json.dumps({"error": "Forbidden: You are not a member of this channel"}).encode("utf-8")

            # Reuse client-provided identity for dedup when available.
            ts = data.get("time", time.time())
            msg_id = data.get("msg_id", "") or generate_msg_id(from_user, message, ts)
            msg_obj = {
                "msg_id": msg_id,
                "from": from_user,
                "text": message,
                "channel": channel_name,
                "time": ts
            }
            if "type" in data:
                msg_obj["type"] = data["type"]

            # Register msg_id so /peer-receive won't duplicate it
            register_msg_id(msg_id)

            # Store message in channel history
            channel["messages"].append(msg_obj)

            # Add notification for all registered users except the sender if it is explicitly a broadcast message
            if data.get("type") == "broadcast":
                for user in peer_registry:
                    if user != from_user:
                        if user not in notifications:
                            notifications[user] = []
                        notifications[user].append({
                            "type": "broadcast",
                            "from": from_user,
                            "channel": channel_name,
                            "preview": message[:50],
                            "time": ts
                        })

            # Wake up any long-polling subscribers for this channel
            subs = channel_subscribers.get(channel_name, [])
            for future in subs:
                if not future.done():
                    future.set_result(msg_obj)
            channel_subscribers[channel_name] = []

            # NOTE: In true P2P mode the frontend sends directly to
            # each peer — the server no longer relays/forwards.

            result = {
                "status": "broadcasted",
                "channel": channel_name,
                "message": message,
            }
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    @app.route('/send-peer', methods=['POST'])
    async def send_peer(headers, body):
        """
        Direct peer communication — send a message to a specific peer
        without routing through the centralized server.

        In true P2P mode the frontend sends directly to the target peer.
        This endpoint persists the message in a DM channel and notifies
        the recipient via the notification queue.

        Expected body: {"from": "...", "to": "...", "message": "..."}
        """
        print("[ChatHelper] /send-peer received: {}".format(body))
        try:
            data = json.loads(body)

            # --- Identity enforcement ---
            violation = enforce_identity_from(headers, data)
            if violation:
                return violation

            from_user = data.get("from", "")
            to_user = data.get("to", "")
            message = data.get("message", "")

            if not from_user or not to_user or not message:
                return json.dumps({"error": "Missing from, to, or message"}).encode("utf-8")

            target = peer_registry.get(to_user)
            if not target or not target.get("online"):
                return json.dumps({"error": "Peer {} not found or offline".format(to_user)}).encode("utf-8")

            # --- Auto-create DM channel (deterministic sorted naming) ---
            dm_channel = "dm:{}".format(":".join(sorted([from_user, to_user])))
            if dm_channel not in channels:
                channels[dm_channel] = {"owner": from_user, "members": set(), "invites": set(), "messages": []}
            dm_info = ensure_channel_shape(dm_channel)
            dm_info["members"].update([from_user, to_user])

            ts = data.get("time", time.time())
            msg_id = data.get("msg_id", "") or generate_msg_id(from_user, message, ts)
            msg_obj = {
                "msg_id": msg_id,
                "type": "direct",
                "from": from_user,
                "to": to_user,
                "text": message,
                "channel": dm_channel,
                "time": ts
            }

            # Register msg_id so /peer-receive won't duplicate it
            register_msg_id(msg_id)

            # Store in DM channel history
            dm_info["messages"].append(msg_obj)

            # Add notification for the recipient
            if to_user not in notifications:
                notifications[to_user] = []
            notifications[to_user].append({
                "type": "message",
                "from": from_user,
                "preview": message[:50],
                "channel": dm_channel,
                "time": time.time()
            })

            # Wake up long-polling subscribers on the DM channel
            subs = channel_subscribers.get(dm_channel, [])
            for future in subs:
                if not future.done():
                    future.set_result(msg_obj)
            channel_subscribers[dm_channel] = []

            result = {
                "status": "sent",
                "from": from_user,
                "to": to_user,
                "message": message,
                "channel": dm_channel
            }
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    # ================================================================
    # P2P INCOMING HANDLERS (receiving end)
    # ================================================================

    @app.route('/peer-incoming', methods=['POST'])
    async def peer_incoming(headers, body):
        """
        Handle an incoming P2P connection request from another peer.
        """
        print("[ChatHelper] /peer-incoming received: {}".format(body))
        try:
            data = json.loads(body)
            from_user = data.get("from", "unknown")

            # Add notification for the receiving user
            for username in peer_registry:
                if username != from_user:
                    if username not in notifications:
                        notifications[username] = []
                    notifications[username].append({
                        "type": "peer-connect",
                        "from": from_user,
                        "time": time.time()
                    })

            result = {"status": "accepted", "from": from_user}
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    @app.route('/peer-receive', methods=['POST'])
    async def peer_receive(headers, body):
        """
        Receive a message from another peer (P2P incoming).
        Store the message and notify any long-polling subscribers.
        """
        print("[ChatHelper] /peer-receive received: {}".format(body))
        try:
            data = json.loads(body)
            channel_name = data.get("channel", "direct")
            from_user = data.get("from", "unknown")
            to_user = data.get("to", "")

            # Auto-create channel if needed (e.g. DM channel from peer)
            created_channel = False
            if channel_name not in channels:
                channels[channel_name] = {"owner": from_user, "members": set(), "invites": set(), "messages": []}
                created_channel = True
            channel = ensure_channel_shape(channel_name)
            if created_channel and channel["owner"] == "":
                channel["owner"] = from_user
            if from_user:
                channel["members"].add(from_user)
            if to_user:
                channel["members"].add(to_user)

            msg_id = data.get("msg_id", "")

            # --- Deduplication: skip if this message was already stored ---
            # This happens when peers share the same server process
            # (e.g. single-machine testing with all peers on 127.0.0.1:2026).
            if msg_id and msg_id in _seen_msg_ids:
                print("[ChatHelper] /peer-receive skipping duplicate msg_id={}".format(msg_id))
                result = {"status": "duplicate-skipped"}
                return json.dumps(result).encode("utf-8")

            msg_obj = {
                "from": from_user,
                "text": data.get("text", ""),
                "channel": channel_name,
                "time": data.get("time", time.time())
            }
            if msg_id:
                msg_obj["msg_id"] = msg_id
                register_msg_id(msg_id)

            # Store message
            channel["messages"].append(msg_obj)

            # Wake up long-polling subscribers
            subs = channel_subscribers.get(channel_name, [])
            for future in subs:
                if not future.done():
                    future.set_result(msg_obj)
            channel_subscribers[channel_name] = []

            # Add notification for the recipient
            if to_user:
                if to_user not in notifications:
                    notifications[to_user] = []
                notifications[to_user].append({
                    "type": "message",
                    "from": from_user,
                    "preview": msg_obj["text"][:50],
                    "time": time.time()
                })
            elif msg_obj.get("type") == "broadcast":
                # Channel broadcast message — notify all local registered users except the sender
                for user in peer_registry:
                    if user != from_user:
                        if user not in notifications:
                            notifications[user] = []
                        notifications[user].append({
                            "type": "broadcast",
                            "from": from_user,
                            "channel": channel_name,
                            "preview": msg_obj["text"][:50],
                            "time": time.time()
                        })

            result = {"status": "received"}
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    # ================================================================
    # CHANNEL MANAGEMENT APIs
    # ================================================================

    @app.route('/channels', methods=['GET'])
    async def list_channels(headers, body):
        """
        List channels the authenticated user has joined.
        Internal peer requests see all channels.
        """
        auth_user = headers.get("x-auth-user", "")
        result = {}
        for name, info in channels.items():
            info = ensure_channel_shape(name)
            if auth_user == "__peer__" or auth_user in info["members"]:
                result[name] = {
                    "owner": info["owner"],
                    "members": list(info["members"]),
                    "invites": list(info["invites"]),
                    "message_count": len(info["messages"])
                }
        return json.dumps({"channels": result}).encode("utf-8")

    @app.route('/channel-messages', methods=['POST'])
    async def channel_messages(headers, body):
        """
        Retrieve messages from a specific channel, optionally filtered
        by timestamp.

        Expected body: {"channel": "...", "since": optional_timestamp}
        """
        try:
            data = json.loads(body)
            channel_name = data.get("channel", "general")
            since = data.get("since", 0)

            if channel_name not in channels:
                return json.dumps({"error": "Channel not found"}).encode("utf-8")
            channel = ensure_channel_shape(channel_name)

            auth_user = headers.get("x-auth-user", "")
            if auth_user != "__peer__":
                if channel_name.startswith("dm:"):
                    parts = channel_name.split(":")
                    if len(parts) >= 3:
                        participants = parts[1:]
                        if auth_user not in participants:
                            return json.dumps({"error": "Forbidden: You are not a participant in this DM"}).encode("utf-8")
                elif auth_user not in channel["members"]:
                    return json.dumps({"error": "Forbidden: You are not a member of this channel"}).encode("utf-8")

            msgs = channel["messages"]
            if since:
                msgs = [m for m in msgs if m.get("time", 0) > since]

            result = {"channel": channel_name, "messages": msgs}
            return json.dumps(result).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    @app.route('/channel-subscribe', methods=['POST'])
    async def channel_subscribe(headers, body):
        """
        Long-polling endpoint — the coroutine suspends (await future)
        until a new message arrives in the specified channel.
        Uses asyncio.Future for non-blocking waiting.

        Expected body: {"channel": "..."}
        """
        try:
            data = json.loads(body)
            channel_name = data.get("channel", "general")

            if channel_name not in channels:
                return json.dumps({"error": "Channel not found"}).encode("utf-8")
            channel = ensure_channel_shape(channel_name)

            auth_user = headers.get("x-auth-user", "")
            if auth_user != "__peer__":
                if channel_name.startswith("dm:"):
                    parts = channel_name.split(":")
                    if len(parts) >= 3:
                        participants = parts[1:]
                        if auth_user not in participants:
                            return json.dumps({"error": "Forbidden: You are not a participant in this DM"}).encode("utf-8")
                elif auth_user not in channel["members"]:
                    return json.dumps({"error": "Forbidden: You are not a member of this channel"}).encode("utf-8")

            print("[ChatHelper] Client subscribing to channel: {}".format(channel_name))

            # Create a Future — coroutine suspends here until resolved
            loop = asyncio.get_event_loop()
            future = loop.create_future()
            if channel_name not in channel_subscribers:
                channel_subscribers[channel_name] = []
            channel_subscribers[channel_name].append(future)

            try:
                # Suspend coroutine; event loop continues serving others
                message = await asyncio.wait_for(future, timeout=30.0)
                return json.dumps({"message": message}).encode("utf-8")
            except asyncio.TimeoutError:
                # Clean up and tell client to reconnect
                if future in channel_subscribers.get(channel_name, []):
                    channel_subscribers[channel_name].remove(future)
                return json.dumps({"timeout": True}).encode("utf-8")
            except asyncio.CancelledError:
                if future in channel_subscribers.get(channel_name, []):
                    channel_subscribers[channel_name].remove(future)
                raise
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    # ================================================================
    # NOTIFICATION SYSTEM
    # ================================================================

    @app.route('/notifications', methods=['POST'])
    async def get_notifications(headers, body):
        """
        Retrieve and clear pending notifications for a user.

        Expected body: {"username": "..."}
        """
        try:
            data = json.loads(body)

            # --- Identity enforcement ---
            violation = enforce_identity(headers, data, field="username")
            if violation:
                return violation

            username = data.get("username", "")

            user_notifs = notifications.get(username, [])
            notifications[username] = []  # Clear after reading

            return json.dumps({"notifications": user_notifs}).encode("utf-8")
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON"}).encode("utf-8")

    # ================================================================
    # BACKWARD-COMPATIBLE SIMPLE CHAT (Long Polling)
    # ================================================================

    @app.route('/chat', methods=['POST'])
    async def chat_send(headers, body):
        """
        Handle incoming chat messages and broadcast to waiting clients.
        """
        print("[ChatHelper] Received message: {}".format(body))

        for future in chat_subscribers:
            if not future.done():
                future.set_result(body)
        chat_subscribers.clear()

        data = {"status": "broadcasted", "message": body}
        return json.dumps(data).encode("utf-8")

    @app.route('/chat', methods=['GET'])
    async def chat_receive(headers, body):
        """
        Long Polling — coroutine suspends until POST /chat wakes it up.
        """
        print("[ChatHelper] Client waiting for a message...")
        future = asyncio.get_event_loop().create_future()
        chat_subscribers.append(future)

        try:
            message = await future
            data = {"message": message}
            return json.dumps(data).encode("utf-8")
        except asyncio.CancelledError:
            if future in chat_subscribers:
                chat_subscribers.remove(future)
            raise
