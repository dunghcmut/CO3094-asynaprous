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
daemon.httpadapter
~~~~~~~~~~~~~~~~~

This module provides a http adapter object to manage and persist 
http settings (headers, bodies). The adapter supports both
raw URL paths and RESTful route definitions, and integrates with
Request and Response objects to handle client-server communication.
"""

from .request import Request
from .response import Response
from .dictionary import CaseInsensitiveDict

import asyncio
import inspect
import json

from .auth import auth_middleware, AUTH_ENABLED

class HttpAdapter:
    """
    A mutable :class:`HTTP adapter <HTTP adapter>` for managing client connections
    and routing requests.

    The `HttpAdapter` class encapsulates the logic for receiving HTTP requests,
    dispatching them to appropriate route handlers, and constructing responses.
    It supports RESTful routing via hooks and integrates with :class:`Request <Request>` 
    and :class:`Response <Response>` objects for full request lifecycle management.

    Attributes:
        ip (str): IP address of the client.
        port (int): Port number of the client.
        conn (socket): Active socket connection.
        connaddr (tuple): Address of the connected client.
        routes (dict): Mapping of route paths to handler functions.
        request (Request): Request object for parsing incoming data.
        response (Response): Response object for building and sending replies.
    """

    __attrs__ = [
        "ip",
        "port",
        "conn",
        "connaddr",
        "routes",
        "request",
        "response",
    ]

    def __init__(self, ip, port, conn, connaddr, routes):
        """
        Initialize a new HttpAdapter instance.

        :param ip (str): IP address of the client.
        :param port (int): Port number of the client.
        :param conn (socket): Active socket connection.
        :param connaddr (tuple): Address of the connected client.
        :param routes (dict): Mapping of route paths to handler functions.
        """

        #: IP address.
        self.ip = ip
        #: Port.
        self.port = port
        #: Connection
        self.conn = conn
        #: Conndection address
        self.connaddr = connaddr
        #: Routes
        self.routes = routes
        #: Request
        self.request = Request()
        #: Response
        self.response = Response()

    @staticmethod
    def _content_length_from_headers(header_text):
        for line in header_text.split("\r\n"):
            if line.lower().startswith("content-length:"):
                try:
                    return int(line.split(":", 1)[1].strip())
                except ValueError:
                    return 0
        return 0

    @classmethod
    def _recv_http_message(cls, conn):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk

        header_bytes, sep, body = data.partition(b"\r\n\r\n")
        if not sep:
            return data.decode("utf-8", errors="replace")

        header_text = header_bytes.decode("utf-8", errors="replace")
        content_length = cls._content_length_from_headers(header_text)
        while len(body) < content_length:
            chunk = conn.recv(4096)
            if not chunk:
                break
            body += chunk

        return (header_bytes + b"\r\n\r\n" + body[:content_length]).decode(
            "utf-8", errors="replace"
        )

    @classmethod
    async def _read_http_message(cls, reader):
        header_bytes = await reader.readuntil(b"\r\n\r\n")
        header_text = header_bytes.decode("utf-8", errors="replace")
        content_length = cls._content_length_from_headers(header_text)
        body = await reader.readexactly(content_length) if content_length else b""
        return (header_bytes + body).decode("utf-8", errors="replace")

    @staticmethod
    def _build_hook_response(content, cors_headers=""):
        if isinstance(content, (dict, list)):
            content = json.dumps(content)
        if isinstance(content, str):
            content = content.encode("utf-8")
        elif content is None:
            content = b""

        return (
            "HTTP/1.1 200 OK\r\n"
            + cors_headers
            + "Content-Type: application/json\r\n"
              "Content-Length: {}\r\n"
              "Connection: close\r\n"
              "\r\n"
        ).format(len(content)).encode("utf-8") + content

    def handle_client(self, conn, addr, routes):
        """
        Handle an incoming client connection.

        This method reads the request from the socket, prepares the request object,
        invokes the appropriate route handler if available, builds the response,
        and sends it back to the client.

        :param conn (socket): The client socket connection.
        :param addr (tuple): The client's address.
        :param routes (dict): The route mapping for dispatching requests.
        """

        # Connection handler.
        self.conn = conn        
        # Connection address.
        self.connaddr = addr
        # Request handler
        req = self.request
        # Response handler
        resp = self.response

        # Handle the request
        msg = self._recv_http_message(conn)
        if not msg:
            conn.close()
            return
        req.prepare(msg, routes)
        print("[HttpAdapter] Invoke handle_client connection {}".format(addr))

        if AUTH_ENABLED:
            authenticated, auth_response, auth_user = asyncio.run(
                auth_middleware(req.headers, msg)
            )
            if not authenticated:
                conn.sendall(auth_response)
                conn.close()
                return
            req.headers["x-auth-user"] = auth_user or ""

        # Handle request hook
        if req.hook:
            import asyncio, inspect
            try:
                if inspect.iscoroutinefunction(req.hook):
                    content = asyncio.run(req.hook(req.headers, req.body))
                else:
                    content = req.hook(req.headers, req.body)
                response = self._build_hook_response(content)
            except Exception as e:
                print("[HttpAdapter] handle_client hook error: {}".format(e))
                response = b"HTTP/1.1 500 Internal Server Error\r\n\r\n"
        else:
            response = resp.build_response(req)

        #print("[HttpAdapter] Response content {}".format(response))
        conn.sendall(response)
        conn.close()

    async def handle_client_coroutine(self, reader, writer):
        """
        Handle an incoming client connection using stream reader writer asynchronously.

        This method reads the request from the socket, prepares the request object,
        invokes the appropriate route handler if available, builds the response,
        and sends it back to the client.

        :param conn (socket): The client socket connection.
        :param addr (tuple): The client's address.
        :param routes (dict): The route mapping for dispatching requests.
        """
        # Request handler
        req = self.request
        # Response handler
        resp = self.response

        addr = writer.get_extra_info("peername")
        print("[HttpAdapter] Invoke handle_client_coroutine connection {}".format(addr))

        try:
            msg_str = await self._read_http_message(reader)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            writer.close()
            await writer.wait_closed()
            return
        req.prepare(msg_str, routes=self.routes)

        # --- CORS headers (needed for cross-origin P2P fetch) ---
        cors_headers = (
            "Access-Control-Allow-Origin: *\r\n"
            "Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS\r\n"
            "Access-Control-Allow-Headers: Content-Type, X-Peer-Token, X-Auth-User, Authorization, Cookie\r\n"
        )

        # --- Handle OPTIONS preflight (CORS) before auth ---
        if req.method == "OPTIONS":
            preflight = (
                "HTTP/1.1 204 No Content\r\n"
                + cors_headers
                + "Content-Length: 0\r\n"
                  "Connection: close\r\n"
                  "\r\n"
            ).encode("utf-8")
            writer.write(preflight)
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return

        # --- Authentication middleware (RFC 2617 / RFC 7235 / RFC 6265) ---
        if AUTH_ENABLED:
            authenticated, auth_response, auth_user = await auth_middleware(req.headers, msg_str)
            if not authenticated:
                writer.write(auth_response)
                await writer.drain()
                writer.close()
                await writer.wait_closed()
                return
            # Inject authenticated identity for downstream handlers
            req.headers["x-auth-user"] = auth_user or ""
        else:
            # When authentication is disabled, trust the user identity claimed in the headers/body/cookie
            auth_user = req.headers.get("x-auth-user", "")
            if not auth_user:
                cookie_header = req.headers.get("cookie", "")
                from .auth import check_session_cookie
                auth_user = check_session_cookie(cookie_header)
            if not auth_user:
                try:
                    import json
                    if req.body:
                        data = json.loads(req.body)
                        auth_user = data.get("username", "") or data.get("from", "")
                except Exception:
                    pass
            req.headers["x-auth-user"] = auth_user or ""

        # Handle request hook
        if req.hook:
            if inspect.iscoroutinefunction(req.hook):
                content = await req.hook(req.headers, req.body)
            else:
                content = req.hook(req.headers, req.body)
            response = self._build_hook_response(content, cors_headers)
        else:
            # Build response
            #print("[HttpAdapter] Start **ASYNC** build_response with type {}".format(type(req)))
            response = resp.build_response(req)

        # Send all the response asynchronously
        writer.write(response)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    @property
    def extract_cookies(self, req, resp):
        """
        Build cookies from the :class:`Request <Request>` headers.

        :param req:(Request) The :class:`Request <Request>` object.
        :param resp: (Response) The res:class:`Response <Response>` object.
        :rtype: cookies - A dictionary of cookie key-value pairs.
        """
        cookies = {}
        for header in headers:
            if header.startswith("Cookie:"):
                cookie_str = header.split(":", 1)[1].strip()
                for pair in cookie_str.split(";"):
                    key, value = pair.strip().split("=")
                    cookies[key] = value
        return cookies

    def build_response(self, req, resp):
        """Builds a :class:`Response <Response>` object 

        :param req: The :class:`Request <Request>` used to generate the response.
        :param resp: The  response object.
        :rtype: Response
        """
        response = Response()

        # Set encoding.
        response.encoding = get_encoding_from_headers(response.headers)
        response.raw = resp
        response.reason = response.raw.reason

        if isinstance(req.url, bytes):
            response.url = req.url.decode("utf-8")
        else:
            response.url = req.url

        # Add new cookies from the server.
        response.cookies = extract_cookies(req)

        # Give the Response some context.
        response.request = req
        response.connection = self

        return response

    def build_json_response(self, req, resp):
        """Builds a :class:`Response <Response>` object from JSON data

        :param req: The :class:`Request <Request>` used to generate the response.
        :param resp: The  response object.
        :rtype: Response
        """
        response = Response(req)

        # Set encoding.
        response.raw = resp

        if isinstance(req.url, bytes):
            response.url = req.url.decode("utf-8")
        else:
            response.url = req.url

        # Give the Response some context.
        response.request = req
        response.connection = self

        return response


    # def get_connection(self, url, proxies=None):
        # """Returns a url connection for the given URL. 

        # :param url: The URL to connect to.
        # :param proxies: (optional) A Requests-style dictionary of proxies used on this request.
        # :rtype: int
        # """

        # proxy = select_proxy(url, proxies)

        # if proxy:
            # proxy = prepend_scheme_if_needed(proxy, "http")
            # proxy_url = parse_url(proxy)
            # if not proxy_url.host:
                # raise InvalidProxyURL(
                    # "Please check proxy URL. It is malformed "
                    # "and could be missing the host."
                # )
            # proxy_manager = self.proxy_manager_for(proxy)
            # conn = proxy_manager.connection_from_url(url)
        # else:
            # # Only scheme should be lower case
            # parsed = urlparse(url)
            # url = parsed.geturl()
            # conn = self.poolmanager.connection_from_url(url)

        # return conn


    def add_headers(self, request):
        """
        Add headers to the request.

        This method is intended to be overridden by subclasses to inject
        custom headers. It does nothing by default.

        
        :param request: :class:`Request <Request>` to add headers to.
        """
        pass

    def build_proxy_headers(self, proxy):
        """Returns a dictionary of the headers to add to any request sent
        through a proxy. 

        :class:`HttpAdapter <HttpAdapter>`.

        :param proxy: The url of the proxy being used for this request.
        :rtype: dict
        """
        headers = {}
        #
        # TODO: build your authentication here
        #       username, password =...
        # we provide dummy auth here
        #
        username, password = ("user1", "password")

        if username:
            headers["Proxy-Authorization"] = (username, password)

        return headers
