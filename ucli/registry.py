"""Static, public capability inventory. Discovery is not authorization."""
from dataclasses import dataclass
from . import __version__

SCHEMA_VERSION = 1
OWNER = "GoreeCloud/UCLI-tools"
MESH_OWNER = "GoreeCloud/mesh"

@dataclass(frozen=True)
class Capability:
    id: str
    command: tuple
    arguments: tuple
    risk: str
    platform: str
    mesh_state: str = "required-unqualified"
    mesh_contract: str = ""
    scope: str = "command"

# Explicit review required for new entries. No filesystem, network, process or
# credential inspection; no executable callback or unrestricted argument bridge.
CAPABILITIES = (
    Capability("ucli.file.stat", ("file", "stat"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.file.hash", ("file", "hash"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.file.find", ("file", "find"), ("root", "pattern"), "local-read", "supported-hosts"),
    Capability("ucli.file.usage", ("file", "usage"), ("root",), "local-read", "supported-hosts"),
    Capability("ucli.file.duplicates", ("file", "duplicates"), ("root",), "local-read", "supported-hosts"),
    Capability("ucli.file.compare", ("file", "compare"), ("left", "right"), "local-read", "supported-hosts"),
    Capability("ucli.file.copy", ("file", "copy"), ("source", "destination", "--apply"), "explicit-write", "supported-hosts"),
    Capability("ucli.file.manifest", ("file", "manifest"), ("root",), "local-read", "supported-hosts"),
    Capability("ucli.file.verify-manifest", ("file", "verify-manifest"), ("root", "manifest_path"), "local-read", "supported-hosts"),
    Capability("ucli.system.info", ("system", "info"), (), "local-read", "supported-hosts"),
    Capability("ucli.system.disk", ("system", "disk"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.system.memory", ("system", "memory"), (), "local-read", "linux-only"),
    Capability("ucli.package.detect", ("package", "detect"), (), "local-read", "supported-hosts"),
    Capability("ucli.network.ip", ("network", "ip"), ("address",), "local-compute", "supported-hosts"),
    Capability("ucli.text.count", ("text", "count"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.text.json-check", ("text", "json-check"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.text.json-format", ("text", "json-format"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.wiki.audit", ("wiki", "audit"), ("root", "manifest"), "local-read", "supported-hosts", "development-qualified", "ucli.wiki.audit", "synthetic-status-only"),
    Capability("ucli.wiki.audit-opencloud", ("wiki", "audit-opencloud"), ("config",), "local-read", "linux-only"),
    Capability("ucli.credential.name", ("credential", "name"), ("service", "purpose", "scope"), "local-compute", "supported-hosts", "development-qualified", "ucli.credential.name", "synthetic-status-only"),
    Capability("ucli.sandbox.status", ("sandbox", "status"), (), "local-compute", "linux-only", scope="local-isolation-probe"),
    Capability("ucli.sandbox.run", ("sandbox", "run"), ("command",), "local-execution", "linux-only", scope="reviewed-local-command-only"),
    Capability("ucli.sandbox.workspace", ("sandbox", "workspace"), ("root", "command"), "local-execution", "linux-only", scope="reviewed-local-read-only-copy"),
    Capability("ucli.sandbox.python-check", ("sandbox", "python-check"), ("root",), "local-compute", "linux-only", scope="reviewed-local-python-syntax"),
    Capability("ucli.sandbox.python-test", ("sandbox", "python-test"), ("root",), "local-execution", "linux-only", scope="reviewed-local-python-unittest"),
    Capability("ucli.sandbox.wheel-check", ("sandbox", "wheel-check"), ("root",), "local-compute", "linux-only", scope="reviewed-local-wheel-integrity"),
    Capability("ucli.sandbox.export", ("sandbox", "export"), ("root", "destination", "command", "--apply"), "explicit-write", "linux-only", scope="reviewed-local-byte-export"),
    Capability("ucli.sandbox.monitor", ("sandbox", "monitor"), (), "local-read", "linux-only", scope="local-aggregate-lifecycle-only"),
    Capability("ucli.sandbox.wheel-build", ("sandbox", "wheel-build"), ("root", "destination", "--apply"), "explicit-write", "linux-only", scope="reviewed-local-flat-wheel-build"),
    Capability("ucli.crypto.inventory", ("crypto", "inventory"), (), "public-metadata", "supported-hosts"),
    Capability("ucli.crypto.classify", ("crypto", "classify"), ("purpose", "algorithm"), "local-compute", "supported-hosts"),
    Capability("ucli.crypto.runtime", ("crypto", "runtime"), (), "local-read", "supported-hosts"),
    Capability("ucli.capability.list", ("capability", "list"), (), "public-metadata", "supported-hosts"),
    Capability("ucli.capability.show", ("capability", "show"), ("capability_id",), "public-metadata", "supported-hosts"),
    Capability("ucli.capability.gaps", ("capability", "gaps"), (), "public-metadata", "supported-hosts"),
    Capability("ucli.adm.status", ("adm",), (), "module-mixed", "module-specific", "development-qualified", "cli-adm.status", "status-only"),
    Capability("ucli.documentor.formats", ("documentor",), (), "module-mixed", "module-specific", "development-qualified", "documentor.formats", "formats-only"),
)

def _row(item):
    return {
        "id": item.id,
        "command": list(item.command),
        "arguments": list(item.arguments),
        "risk": item.risk,
        "platform": item.platform,
        "scope": item.scope,
        "mesh": {
            "required": True,
            "state": item.mesh_state,
            "contract": item.mesh_contract or None,
            "production_authorized": False,
        },
        "remote_execution_allowed": False,
    }

def _envelope(items):
    return {
        "schema_version": SCHEMA_VERSION,
        "owner": OWNER,
        "mesh_owner": MESH_OWNER,
        "ucli_version": __version__,
        "kind": "public-static-inventory",
        "capabilities": [_row(item) for item in sorted(items, key=lambda x: x.id)],
    }

def catalog():
    """Return metadata only; never probe installed modules or devices."""
    return _envelope(CAPABILITIES)

def describe(capability_id):
    for item in CAPABILITIES:
        if capability_id == item.id:
            return _envelope((item,))
    raise ValueError("unknown capability ID")

def gaps():
    """List entries lacking development qualification, not runtime health."""
    return _envelope(item for item in CAPABILITIES if item.mesh_state == "required-unqualified")
