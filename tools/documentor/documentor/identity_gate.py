"""Non-networked production integration candidate.

The host must supply an authenticated Identity introspection adapter and
independent owner, Mesh, GoreeShield and Wardveil policy decisions. This
module never issues tokens, discovers endpoints or grants access by itself.
No public transport is enabled by importing it.
"""
from dataclasses import dataclass
import re
import time
from urllib.parse import urlsplit
from .formats import DocumentError
from .cli import dispatch, tools

READ_SCOPE = "documentor:read"
TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{20,8192}={0,2}")


def https_uri(value):
    if not isinstance(value,str) or len(value)>2048 or any(ord(c)<33 or ord(c)==127 for c in value):
        raise DocumentError("invalid Identity resource configuration")
    p=urlsplit(value)
    if p.scheme!="https" or not p.hostname or p.username or p.password or p.fragment or p.query:
        raise DocumentError("Identity issuer and resource must be explicit HTTPS URLs")
    return value


@dataclass(frozen=True)
class Actor:
    issuer: str
    subject: str
    client_id: str
    scopes: frozenset
    expires: int


@dataclass(frozen=True)
class Intent:
    tool: str
    path: str | None


class IdentityGate:
    """Per-call token introspection and independent fail-closed read grants."""

    def __init__(self, *, issuer, resource, introspect, owner, mesh, privacy, security,
                 client_ids, clock=time.time):
        self.issuer=https_uri(issuer)
        self.resource=https_uri(resource)
        if self.issuer==self.resource:
            raise DocumentError("authorization server and protected resource must be distinct")
        if type(client_ids) not in (list,tuple,set,frozenset):
            raise DocumentError("explicit Identity client allowlist required")
        self.clients=frozenset(client_ids)
        if not self.clients or len(self.clients)>32 or any(type(x) is not str or not x or len(x)>256 for x in self.clients):
            raise DocumentError("explicit Identity client allowlist required")
        if not all(callable(x) for x in (introspect,owner,mesh,privacy,security,clock)):
            raise DocumentError("all authorization adapters required")
        self.introspect=introspect
        self.policies=(owner,mesh,privacy,security)
        self.clock=clock

    def actor(self, bearer):
        if type(bearer) is not str or not TOKEN.fullmatch(bearer):
            raise DocumentError("authorization denied")
        try:
            data=self.introspect(bearer)
            if type(data) is not dict or data.get("active") is not True:
                raise ValueError
            # Accept only the exact protected resource; never a client ID or
            # multi-resource token, identity token, or caller-supplied metadata.
            aud=data.get("aud")
            if not (aud==self.resource or type(aud) is list and aud==[self.resource]):
                raise ValueError
            # These two fields MUST be independently established by the trusted
            # Identity adapter, not inferred from active=true or an absent cnf.
            # Authentik raw introspection can include refresh tokens and omit cnf.
            if (data.get("token_use")!="access" or data.get("sender_constrained") is not False
                    or data.get("iss")!=self.issuer or data.get("token_type")!="Bearer"):
                raise ValueError
            sub,client,scope,exp=(data[k] for k in ("sub","client_id","scope","exp"))
            if type(sub) is not str or not sub or len(sub)>256 or type(client) is not str or client not in self.clients:
                raise ValueError
            if type(scope) is not str or len(scope)>1024 or type(exp) is not int:
                raise ValueError
            if not self.clock()<exp:
                raise ValueError
            if "nbf" in data and (type(data["nbf"]) is not int or data["nbf"]>self.clock()):
                raise ValueError
            scopes=frozenset(scope.split())
            if READ_SCOPE not in scopes:
                raise ValueError
            # Bound tokens need proof-of-possession validation, not bearer use.
            if "cnf" in data:
                raise ValueError
            return Actor(self.issuer,sub,client,scopes,exp)
        except Exception:
            raise DocumentError("authorization denied") from None

    def authorize(self,actor,intent):
        try:
            if not self.clock()<actor.expires:
                raise ValueError
            for decision in self.policies:
                if decision(actor,intent) is not True:
                    raise ValueError
            if not self.clock()<actor.expires:
                raise ValueError
        except Exception:
            raise DocumentError("authorization denied") from None

    def invoke(self,ws,bearer,name,args,allowed):
        actor=self.actor(bearer)
        if name not in {t["name"] for t in tools(False,False)}:
            raise DocumentError("authorization denied")
        if type(args) is not dict:
            raise DocumentError("authorization denied")
        path=args.get("path")
        if name=="document_read" and (type(path) is not str or path not in allowed):
            raise DocumentError("authorization denied")
        self.authorize(actor,Intent(name,path))
        return dispatch(ws,name,args,False,allowed,None)

    def protected_resource_metadata(self):
        # Candidate RFC 9728 metadata, not served by the loopback preview.
        return {"resource":self.resource,"authorization_servers":[self.issuer],
                "scopes_supported":[READ_SCOPE],"bearer_methods_supported":["header"]}
