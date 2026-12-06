"""Synthetic policy qualification; no real token, network or identity service."""
import tempfile
import unittest
from documentor.identity_gate import IdentityGate, READ_SCOPE
from documentor.formats import DocumentError
from documentor.workspace import Workspace

ISSUER="https://identity.example.invalid/application/o/documentor/"
RESOURCE="https://documentor.example.invalid/mcp"
TOKEN="synthetic-token-for-tests-only"
NOW=1000

class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.ws=Workspace(self.tmp.name)
        self.ws.create("allowed.md","Synthetic permitted")
        self.ws.create("private.md","Synthetic denied")
        self.claims=dict(active=True,iss=ISSUER,aud=RESOURCE,token_type="Bearer",token_use="access",sender_constrained=False,sub="owner",client_id="approved",scope=READ_SCOPE,exp=NOW+60)
        self.events=[]
        self.gate=self.build()

    def tearDown(self):
        self.ws.close()
        self.tmp.cleanup()

    def build(self,**overrides):
        def introspect(token):
            self.events.append("identity")
            return self.claims.copy()
        def policy(name):
            def decide(actor,intent):
                self.events.append(name)
                return actor.subject=="owner" and intent.path in ("allowed.md",None)
            return decide
        kwargs=dict(issuer=ISSUER,resource=RESOURCE,introspect=introspect,owner=policy("owner"),mesh=policy("mesh"),privacy=policy("privacy"),security=policy("security"),client_ids={"approved"},clock=lambda:NOW)
        kwargs.update(overrides)
        return IdentityGate(**kwargs)

    def read(self,gate=None,path="allowed.md",token=TOKEN):
        return (gate or self.gate).invoke(self.ws,token,"document_read",{"path":path},{"allowed.md"})

    def test_independent_gates_and_metadata(self):
        self.assertEqual(self.read()["text"],"Synthetic permitted")
        self.assertEqual(self.events,["identity","owner","mesh","privacy","security"])
        self.assertEqual(self.gate.protected_resource_metadata()["resource"],RESOURCE)

    def test_revoke_per_call(self):
        self.read()
        self.claims["active"]=False
        with self.assertRaises(DocumentError): self.read()
        self.assertEqual(self.events.count("identity"),2)

    def test_token_and_claim_negatives(self):
        original=self.claims.copy()
        for updates in ({"active":1},{"iss":"https://other.invalid"},{"aud":"approved"},
                        {"aud":[RESOURCE,"https://other.invalid"]},{"scope":"openid"},
                        {"exp":NOW},{"exp":True},{"nbf":NOW+1},{"client_id":"unapproved"},
                        {"sub":""},{"token_type":"DPoP"},{"token_use":"refresh"},{"sender_constrained":True},{"sender_constrained":None},{"cnf":{}},{"sub":"other"}):
            with self.subTest(updates=updates):
                self.claims={**original,**updates}
                with self.assertRaises(DocumentError): self.read()
        self.claims=original
        with self.assertRaises(DocumentError): self.read(token="bad")
        for key in ("token_use","sender_constrained","token_type"):
            self.claims=original.copy()
            del self.claims[key]
            with self.assertRaises(DocumentError): self.read()

    def test_path_and_mutation_denial(self):
        with self.assertRaises(DocumentError): self.read(path="private.md")
        with self.assertRaises(DocumentError):
            self.gate.invoke(self.ws,TOKEN,"document_create",{"path":"allowed.md","text":"Overwrite"},{"allowed.md"})
        self.assertEqual(self.ws.read("allowed.md")["text"],"Synthetic permitted")

    def test_each_policy_must_explicitly_allow(self):
        for policy in ("owner","mesh","privacy","security"):
            for result in (False,None,1,"true"):
                with self.subTest(policy=policy,result=result):
                    with self.assertRaises(DocumentError): self.read(self.build(**{policy:lambda *_:result}))

    def test_errors_do_not_leak(self):
        def broken(*args):
            raise RuntimeError("private credential should not escape")
        for name in ("introspect","owner","mesh","privacy","security"):
            with self.assertRaisesRegex(DocumentError,"^authorization denied$"):
                self.read(self.build(**{name:broken}))

    def test_no_default_client_or_http_issuer(self):
        for changes in ({"client_ids":set()},{"issuer":"http://identity.invalid"},{"resource":ISSUER},{"client_ids":"approved"}):
            with self.assertRaises(DocumentError): self.build(**changes)

if __name__=="__main__":
    unittest.main()
