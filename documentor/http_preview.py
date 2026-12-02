"""Explicitly experimental loopback-only, read-only transport qualification.
Not an OAuth resource server. Never proxy or expose this preview to a network.
"""
import base64
import hmac
import json
import os
import re
import stat
from http.server import BaseHTTPRequestHandler, HTTPServer
from . import modern
from .formats import DocumentError
from .cli import strict_json, ERRORS, safe_error, dispatch, tools

MAX_BODY=65536


def token_file(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_nlink!=1 or s.st_mode&0o077:
            raise DocumentError("preview token file must be owner-only and regular")
        token=os.read(fd,257).decode("ascii").removesuffix("\n")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}",token):
            raise DocumentError("preview token must contain 43–128 URL-safe characters")
        return token
    finally:
        os.close(fd)


class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self,*args):
        pass

    def reply(self,status,data=None,auth=False):
        raw=json.dumps(data,ensure_ascii=True,separators=(",",":")).encode() if data is not None else b""
        self.send_response(status)
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Connection","close")
        if auth:
            self.send_header("WWW-Authenticate",'Bearer realm="local-preview"')
        if raw:
            self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        if raw:
            self.wfile.write(raw)
        self.close_connection=True

    def header(self,name):
        values=self.headers.get_all(name,[])
        if len(values)>1:
            raise ValueError("duplicate header")
        return values[0] if values else None

    def gate(self):
        try:
            if self.path!="/mcp":
                self.reply(404); return False
            host=self.header("Host")
            allowed=f"127.0.0.1:{self.server.server_port}"
            if host!=allowed:
                self.reply(403); return False
            # No browser-origin callers, proxy forwarding, or cookies.
            if (self.header("Origin") is not None or self.header("Cookie") is not None
                    or any(x.lower()=="forwarded" or x.lower().startswith("x-forwarded-") for x in self.headers)):
                self.reply(403); return False
            auth=self.header("Authorization")
            if auth is None or not hmac.compare_digest(auth.encode("utf-8"),self.server.bearer):
                self.reply(401,auth=True); return False
            return True
        except (ValueError,UnicodeError):
            self.reply(400); return False

    def do_GET(self):
        if self.gate():
            self.reply(405)

    do_DELETE=do_GET
    do_OPTIONS=do_GET
    do_HEAD=do_GET
    do_PUT=do_GET

    def do_POST(self):
        if not self.gate():
            return
        try:
            if self.header("Transfer-Encoding") is not None or self.header("Content-Encoding") is not None:
                self.reply(400);return
            length=self.header("Content-Length")
            if length is None or not re.fullmatch(r"[0-9]{1,6}",length):
                self.reply(400);return
            n=int(length)
            if not 0<n<=MAX_BODY:
                self.reply(413);return
            if self.header("Content-Type") not in ("application/json","application/json; charset=utf-8"):
                self.reply(415);return
            accept=self.header("Accept") or ""
            media={x.split(";",1)[0].strip() for x in accept.split(",")}
            if not {"application/json","text/event-stream"}<=media:
                self.reply(406);return
            body=self.rfile.read(n)
            if len(body)!=n:
                self.reply(400);return
            req=strict_json(body.decode("utf-8"))
            if not isinstance(req,dict):
                self.reply(400,modern.error(None,-32600,"invalid request"));return
            rid=req.get("id")
            if type(rid) not in (str,int):
                self.reply(400,modern.error(None,-32600,"request id required"));return
            params=req.get("params")
            meta=params.get("_meta") if isinstance(params,dict) else None
            method=req.get("method")
            version=self.header("MCP-Protocol-Version")
            method_header=self.header("Mcp-Method")
            name_header=self.header("Mcp-Name")
            if version is None or method_header is None:
                self.reply(400,modern.error(rid,-32602,"required transport headers missing"));return
            if version!=modern.VERSION:
                self.reply(400,modern.error(rid,-32022,"Unsupported protocol version",{"supported":[modern.VERSION],"requested":version}));return
            if not isinstance(meta,dict):
                self.reply(400,modern.error(rid,-32602,"required request metadata missing"));return
            if version!=meta.get(modern.PREFIX+"protocolVersion") or method_header!=method:
                self.reply(400,modern.error(rid,-32020,"Header mismatch"));return
            if method=="tools/call":
                if name_header is None:
                    self.reply(400,modern.error(rid,-32602,"tool header required"));return
                if name_header.startswith("=?base64?") and name_header.endswith("?="):
                    name_header=base64.b64decode(name_header[9:-2],validate=True).decode("utf-8")
                if name_header!=params.get("name"):
                    self.reply(400,modern.error(rid,-32020,"Header mismatch"));return
            response=modern.handle(req,self.server.tools,self.server.invoke,ERRORS,safe_error)
            code=response.get("error",{}).get("code")
            self.reply(404 if code==-32601 else 400 if code is not None else 200,response)
        except (ValueError,UnicodeError,RecursionError,TimeoutError):
            self.reply(400,modern.error(None,-32700,"invalid request"))


def server(ws,allowed,token,port=0):
    if not allowed or len(allowed)>32:
        raise DocumentError("preview requires 1–32 exact read paths")
    for path in allowed:
        with ws.parent(path):
            pass
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}",token):
        raise DocumentError("invalid preview token")
    http=HTTPServer(("127.0.0.1",port),Handler)
    http.bearer=("Bearer "+token).encode("ascii")
    http.tools=tools(False,False)
    http.invoke=lambda name,args: dispatch(ws,name,args,False,allowed,None)
    return http
