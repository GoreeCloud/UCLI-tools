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
    Capability("ucli.sandbox.probe", ("sandbox", "probe"), (), "local-execution", "linux-only", scope="owner-local-fixed-synthetic-probe"),
    Capability("ucli.sandbox.python", ("sandbox", "python"), ("path", "expected_sha256"), "local-execution", "linux-only", scope="owner-local-reviewed-offline-python"),
    Capability("ucli.sandbox.plan", ("sandbox", "plan"), ("path", "expected_sha256"), "local-read", "linux-only", scope="owner-local-reviewed-pipeline-preview"),
    Capability("ucli.sandbox.run", ("sandbox", "run"), ("path", "expected_sha256"), "local-execution", "linux-only", scope="owner-local-reviewed-offline-pipeline"),
    Capability("ucli.sandbox.guarded-probe", ("sandbox", "guarded-probe"), (), "local-execution", "linux-only", scope="owner-local-transient-resource-guard-probe"),
    Capability("ucli.sandbox.guarded-python", ("sandbox", "guarded-python"), ("path", "expected_sha256"), "local-execution", "linux-only", scope="owner-local-reviewed-resource-guard-python"),
    Capability("ucli.sandbox.guarded-run", ("sandbox", "guarded-run"), ("path", "expected_sha256"), "local-execution", "linux-only", scope="owner-local-reviewed-resource-guard-pipeline"),
    Capability("ucli.sandbox.record", ("sandbox", "record"), ("path", "expected_sha256"), "local-execution", "linux-only", scope="owner-local-guarded-pipeline-digest-witness"),
    Capability("ucli.sandbox.replay", ("sandbox", "replay"), ("path", "expected_sha256", "receipt_path", "expected_receipt_sha256"), "local-execution", "linux-only", scope="owner-local-reviewed-guarded-pipeline-replay"),
    Capability("ucli.browser.system-inventory", ("browser", "system-inventory"), (), "local-read", "linux-only", scope="owner-local-system-chromium-fingerprint"),
    Capability("ucli.browser.system-fixture", ("browser", "system-fixture"), ("browser_sha256",), "local-execution", "linux-only", scope="owner-local-system-chromium-fixture"),
    Capability("ucli.browser.system-render", ("browser", "system-render"), ("path", "expected_sha256", "browser_sha256"), "local-execution", "linux-only", scope="owner-local-system-chromium-reviewed-render"),
    Capability("ucli.browser.guarded-fixture", ("browser", "guarded-fixture"), ("browser_sha256",), "local-execution", "linux-only", scope="owner-local-resource-guarded-browser-fixture"),
    Capability("ucli.browser.guarded-render", ("browser", "guarded-render"), ("path", "expected_sha256", "browser_sha256"), "local-execution", "linux-only", scope="owner-local-resource-guarded-browser-render"),
    Capability("ucli.browser.capture-png", ("browser", "capture-png"), ("path", "expected_sha256", "browser_sha256", "output"), "explicit-write", "linux-only", scope="owner-local-exclusive-guarded-png-capture"),
    Capability("ucli.browser.capture-pdf", ("browser", "capture-pdf"), ("path", "expected_sha256", "browser_sha256", "output"), "explicit-write", "linux-only", scope="owner-local-exclusive-guarded-pdf-capture"),
    Capability("ucli.browser.inspect", ("browser", "inspect"), ("path", "expected_sha256", "browser_sha256"), "local-execution", "linux-only", scope="owner-local-guarded-dom-structural-inspection"),
    Capability("ucli.browser.automate", ("browser", "automate"), ("path", "expected_sha256", "browser_sha256", "plan_path", "plan_sha256"), "local-execution", "linux-only", scope="owner-local-guarded-dom-assertion-workflow"),
    Capability("ucli.sandbox.workspace-plan", ("sandbox", "workspace-plan"), ("root", "plan_path", "plan_sha256"), "local-read", "linux-only", scope="owner-local-private-workspace-preview"),
    Capability("ucli.sandbox.workspace-run", ("sandbox", "workspace-run"), ("root", "plan_path", "plan_sha256"), "local-execution", "linux-only", scope="owner-local-ephemeral-workspace"),
    Capability("ucli.sandbox.workspace-export", ("sandbox", "workspace-export"), ("root", "plan_path", "plan_sha256", "result_sha256", "output"), "explicit-write", "linux-only", scope="owner-local-pinned-workspace-result-export"),
    Capability("ucli.browser.renderer-probe", ("browser", "renderer-probe"), ("browser_sha256",), "local-execution", "linux-only", scope="owner-local-fixed-renderer-control-observation"),
    Capability("ucli.browser.interactive-fixture", ("browser", "interactive-fixture"), ("browser_sha256",), "local-execution", "linux-only", scope="owner-local-guarded-pipe-interaction-fixture"),
    Capability("ucli.browser.interact", ("browser", "interact"), ("path", "expected_sha256", "browser_sha256", "plan_path", "plan_sha256"), "local-execution", "linux-only", scope="owner-local-reviewed-dom-interaction"),
    Capability("ucli.sandbox.agent-inventory", ("sandbox", "agent-inventory"), (), "public-metadata", "supported-hosts", scope="fixed-agent-capability-inventory"),
    Capability("ucli.sandbox.agent-plan", ("sandbox", "agent-plan"), ("root", "plan_path", "plan_sha256"), "local-read", "linux-only", scope="owner-local-reviewed-agent-plan"),
    Capability("ucli.sandbox.agent-run", ("sandbox", "agent-run"), ("root", "plan_path", "plan_sha256", "admission_path", "admission_sha256"), "local-execution", "linux-only", scope="owner-local-explicitly-admitted-fixed-agent-execution"),
    Capability("ucli.browser.grid-inventory", ("browser", "grid-inventory"), (), "public-metadata", "supported-hosts", scope="fixed-local-browser-grid-limits"),
    Capability("ucli.browser.grid-plan", ("browser", "grid-plan"), ("root", "manifest", "manifest_sha256"), "local-read", "linux-only", scope="owner-local-reviewed-browser-queue"),
    Capability("ucli.browser.grid-run", ("browser", "grid-run"), ("root", "manifest", "manifest_sha256", "admission", "admission_sha256"), "local-execution", "linux-only", scope="owner-local-sequential-guarded-browser-queue"),
    Capability("ucli.sandbox.monitor", ("sandbox", "monitor"), (), "local-read", "linux-only", scope="owner-local-aggregate-guard-lifecycle-observation"),
    Capability("ucli.sandbox.python-check", ("sandbox", "python-check"), ("root", "manifest", "manifest_sha256"), "local-execution", "linux-only", scope="owner-local-pinned-python-syntax-only"),
    Capability("ucli.sandbox.python-test", ("sandbox", "python-test"), ("root", "manifest", "manifest_sha256"), "local-execution", "linux-only", scope="owner-local-pinned-reviewed-unittest"),
    Capability("ucli.sandbox.wheel-check", ("sandbox", "wheel-check"), ("path", "expected_sha256"), "local-execution", "linux-only", scope="owner-local-pinned-flat-wheel-integrity"),
    Capability("ucli.sandbox.wheel-build", ("sandbox", "wheel-build"), ("root", "manifest", "manifest_sha256"), "local-execution", "linux-only", scope="owner-local-deterministic-wheel-build"),
    Capability("ucli.sandbox.wheel-export", ("sandbox", "wheel-export"), ("root", "manifest", "manifest_sha256", "wheel_sha256", "output"), "explicit-write", "linux-only", scope="owner-local-pinned-wheel-exclusive-publication"),
    Capability("ucli.browser.doctor", ("browser", "doctor"), (), "local-execution", "linux-only", scope="owner-local-browser-profile-diagnostic"),
    Capability("ucli.browser.inventory", ("browser", "inventory"), ("runtime_dir",), "local-read", "linux-only", scope="owner-local-browser-runtime-fingerprint"),
    Capability("ucli.browser.fixture", ("browser", "fixture"), ("runtime_dir", "browser_sha256"), "local-execution", "linux-only", scope="owner-local-fixed-browser-fixture"),
    Capability("ucli.browser.render", ("browser", "render"), ("path", "expected_sha256", "runtime_dir", "browser_sha256"), "local-execution", "linux-only", scope="owner-local-reviewed-offline-html"),
    Capability("ucli.file.stat", ("file", "stat"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.file.hash", ("file", "hash"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.file.copy-plan", ("file", "copy-plan"), ("source", "destination"), "local-read", "supported-hosts", scope="owner-local-advisory-plan"),
    Capability("ucli.file.copy-reviewed", ("file", "copy-reviewed"), ("source", "destination", "expected_plan_sha256", "--apply"), "explicit-write", "linux-only", scope="owner-local-private-workspace-copy"),
    Capability("ucli.file.copy-observe", ("file", "copy-observe"), ("source", "destination", "expected_plan_sha256"), "local-read", "linux-only", scope="owner-local-private-workspace-observation"),
    Capability("ucli.file.copy-witness", ("file", "copy-witness"), ("source", "destination", "expected_plan_sha256", "expected_witness_sha256"), "local-read", "linux-only", scope="owner-local-continuity-evidence"),
    Capability("ucli.file.copy-recheck", ("file", "copy-recheck"), ("source", "destination", "expected_plan_sha256"), "local-read", "supported-hosts", scope="owner-local-advisory-plan"),
    Capability("ucli.file.verify-hash", ("file", "verify-hash"), ("path", "expected_sha256"), "local-read", "supported-hosts", scope="owner-local-digest-evidence"),
    Capability("ucli.file.find", ("file", "find"), ("root", "pattern"), "local-read", "supported-hosts"),
    Capability("ucli.file.usage", ("file", "usage"), ("root",), "local-read", "supported-hosts"),
    Capability("ucli.file.duplicates", ("file", "duplicates"), ("root",), "local-read", "supported-hosts"),
    Capability("ucli.file.zip-audit", ("file", "zip-audit"), ("path",), "local-read", "supported-hosts", "development-qualified", "ucli.file.zip-audit", "synthetic-status-only"),
    Capability("ucli.file.compare", ("file", "compare"), ("left", "right"), "local-read", "supported-hosts"),
    Capability("ucli.file.copy", ("file", "copy"), ("source", "destination", "--apply"), "explicit-write", "supported-hosts"),
    Capability("ucli.file.manifest", ("file", "manifest"), ("root",), "local-read", "supported-hosts"),
    Capability("ucli.file.verify-manifest", ("file", "verify-manifest"), ("root", "manifest_path"), "local-read", "supported-hosts"),
    Capability("ucli.storage.pool-topology", ("storage", "pool-topology"), (), "local-read", "linux-only", scope="owner-local-block-dependency-graph"),
    Capability("ucli.storage.pool-assess", ("storage", "pool-assess"), ("topology_path", "request_path", "expected_sha256"), "local-read", "linux-only", scope="owner-local-nominal-pool-assessment"),
    Capability("ucli.storage.pulse-sample", ("storage", "pulse-sample"), ("alias",), "local-read", "linux-only", scope="owner-local-boot-scoped-io-counters"),
    Capability("ucli.storage.pulse-compare", ("storage", "pulse-compare"), ("before_path", "after_path", "expected_before", "expected_after"), "local-read", "linux-only", scope="owner-local-boot-scoped-io-counters"),
    Capability("ucli.storage.pulse-live", ("storage", "pulse-live"), ("before_path", "alias", "expected_before"), "local-read", "linux-only", scope="owner-local-boot-scoped-io-counters"),
    Capability("ucli.storage.recovery-assess", ("storage", "recovery-assess"), ("path", "sector_bytes", "manifest_path", "expected_sha256"), "local-read", "linux-only", scope="owner-local-backup-image-evidence"),
    Capability("ucli.storage.recovery-selftest", ("storage", "recovery-selftest"), (), "local-compute", "linux-only", scope="owner-local-fixed-synthetic-image-workspace"),
    Capability("ucli.storage.rescue-diagnose", ("storage", "rescue-diagnose"), ("path", "sector_bytes"), "local-read", "linux-only", scope="owner-local-degraded-gpt-evidence"),
    Capability("ucli.storage.rescue-selftest", ("storage", "rescue-selftest"), (), "local-compute", "linux-only", scope="owner-local-fixed-synthetic-image-workspace"),
    Capability("ucli.storage.clone-manifest", ("storage", "clone-manifest"), ("path",), "local-read", "linux-only", scope="owner-local-bounded-image-content"),
    Capability("ucli.storage.clone-verify", ("storage", "clone-verify"), ("path", "manifest_path", "expected_sha256"), "local-read", "linux-only", scope="owner-local-bounded-image-content"),
    Capability("ucli.storage.clone-selftest", ("storage", "clone-selftest"), (), "local-compute", "linux-only", scope="owner-local-fixed-synthetic-image-workspace"),
    Capability("ucli.storage.identity-inspect", ("storage", "identity-inspect"), ("alias",), "local-read", "linux-only", scope="owner-local-nvme-eui-observation"),
    Capability("ucli.storage.identity-recheck", ("storage", "identity-recheck"), ("alias", "expected_identity_sha256", "expected_geometry_sha256"), "local-read", "linux-only", scope="owner-local-nvme-eui-observation"),
    Capability("ucli.storage.filesystem-evidence", ("storage", "filesystem-evidence"), ("path",), "local-read", "linux-only", scope="owner-local-advisory-filesystem-evidence"),
    Capability("ucli.storage.filesystem-assess", ("storage", "filesystem-assess"), ("geometry_path", "request_path", "evidence_path", "expected_plan_sha256", "expected_evidence_sha256"), "local-read", "linux-only", scope="owner-local-advisory-filesystem-compatibility"),
    Capability("ucli.storage.drift-compare", ("storage", "drift-compare"), ("baseline_path", "current_path", "expected_sha256"), "local-read", "linux-only", scope="owner-local-topology-record-comparison"),
    Capability("ucli.storage.drift-live", ("storage", "drift-live"), ("baseline_path", "expected_sha256"), "local-read", "linux-only", scope="owner-local-kernel-topology"),
    Capability("ucli.storage.guard-inspect", ("storage", "guard-inspect"), ("alias",), "local-read", "linux-only", scope="owner-local-boot-scoped-device-observation"),
    Capability("ucli.storage.guard-recheck", ("storage", "guard-recheck"), ("alias", "expected_sha256"), "local-read", "linux-only", scope="owner-local-boot-scoped-device-observation"),
    Capability("ucli.storage.native-selftest", ("storage", "native-selftest"), (), "local-compute", "linux-only", scope="owner-local-fixed-synthetic-image-workspace"),
    Capability("ucli.storage.image-plan", ("storage", "image-plan"), ("path", "sector_bytes", "request_path"), "local-read", "linux-only", scope="owner-local-gpt-image-rehearsal"),
    Capability("ucli.storage.image-rehearse", ("storage", "image-rehearse"), ("before_path", "after_path", "sector_bytes", "request_path", "expected_sha256"), "local-read", "linux-only", scope="owner-local-gpt-image-rehearsal"),
    Capability("ucli.storage.image-audit", ("storage", "image-audit"), ("path", "sector_bytes"), "local-read", "linux-only", scope="owner-local-gpt-image-metadata"),
    Capability("ucli.storage.inventory", ("storage", "inventory"), (), "local-read", "linux-only", scope="owner-local-kernel-topology"),
    Capability("ucli.storage.atlas", ("storage", "atlas"), ('path',), "local-read", "linux-only", scope="owner-local-advisory-storage"),
    Capability("ucli.storage.plan", ("storage", "plan"), ('path', 'request_path'), "local-read", "linux-only", scope="owner-local-advisory-storage"),
    Capability("ucli.storage.recheck", ("storage", "recheck"), ('path', 'request_path', 'expected_sha256'), "local-read", "linux-only", scope="owner-local-advisory-storage"),
    Capability("ucli.storage.forecast", ("storage", "forecast"), ('path',), "local-read", "linux-only", scope="owner-local-advisory-storage"),
    Capability("ucli.android-access.start", ("android-access", "start"), (), "local-execution", "supported-hosts", scope="owner-usb-phone-interactive-read-only-helper"),
    Capability("ucli.system.info", ("system", "info"), (), "local-read", "supported-hosts"),
    Capability("ucli.system.disk", ("system", "disk"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.system.mount-check", ("system", "mount-check"), ("mount_path", "expected_uuid", "export_path"), "local-read", "linux-only", scope="owner-local-mount-observation"),
    Capability("ucli.system.doctor", ("system", "doctor"), ("path",), "local-read", "supported-hosts", scope="owner-local-resource-observation"),
    Capability("ucli.system.memory", ("system", "memory"), (), "local-read", "linux-only"),
    Capability("ucli.file.tree-compare", ("file", "tree-compare"), ("left", "right"), "local-read", "supported-hosts", scope="owner-local-folder-comparison"),
    Capability("ucli.file.verify-sums", ("file", "verify-sums"), ("path",), "local-read", "supported-hosts", scope="owner-local-checksum-list"),
    Capability("ucli.file.secret-scan", ("file", "secret-scan"), ("root",), "local-read", "supported-hosts", scope="owner-local-credential-pattern-locations"),
    Capability("ucli.text.diff", ("text", "diff"), ("left", "right"), "local-read", "supported-hosts", scope="owner-local-text-comparison"),
    Capability("ucli.text.hidden-check", ("text", "hidden-check"), ("path",), "local-read", "supported-hosts", scope="owner-local-hidden-characters"),
    Capability("ucli.data.csv-check", ("data", "csv-check"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.data.csv-to-json", ("data", "csv-to-json"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.data.jsonl-check", ("data", "jsonl-check"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.data.toml-check", ("data", "toml-check"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.time.convert", ("time", "convert"), ("value", "zone"), "local-compute", "supported-hosts"),
    Capability("ucli.wiki.links", ("wiki", "links"), ("root",), "local-read", "supported-hosts", scope="owner-local-markdown-links"),
    Capability("ucli.repo.secret-history", ("repo", "secret-history"), ("path",), "local-read", "linux-only", scope="owner-local-git-history-credential-locations"),
    Capability("ucli.artifact.publish-plan", ("artifact", "publish-plan"), ("config", "platform", "product", "file"), "local-read", "linux-only", scope="owner-local-single-publisher-artifact-folder"),
    Capability("ucli.artifact.publish", ("artifact", "publish"), ("config", "platform", "product", "file", "expected_plan_sha256", "--apply"), "explicit-write", "linux-only", scope="owner-local-single-publisher-artifact-folder"),
    Capability("ucli.artifact.publish-status", ("artifact", "publish-status"), ("config", "platform", "product"), "local-read", "linux-only", scope="owner-local-single-publisher-artifact-folder"),
    Capability("ucli.artifact.publish-resolve", ("artifact", "publish-resolve"), ("config", "platform", "product", "--apply"), "explicit-write", "linux-only", scope="owner-local-single-publisher-artifact-folder"),
    Capability("ucli.artifact.publish-log", ("artifact", "publish-log"), ("config", "--apply"), "explicit-write", "linux-only", scope="owner-local-single-publisher-artifact-folder"),
    Capability("ucli.artifact.audit", ("artifact", "audit"), ("root",), "local-read", "supported-hosts", scope="owner-local-artifact-folder-counts"),
    Capability("ucli.package.detect", ("package", "detect"), (), "local-read", "supported-hosts"),
    Capability("ucli.network.ip", ("network", "ip"), ("address",), "local-compute", "supported-hosts"),
    Capability("ucli.text.count", ("text", "count"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.text.json-check", ("text", "json-check"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.text.json-format", ("text", "json-format"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.wiki.audit", ("wiki", "audit"), ("root", "manifest"), "local-read", "supported-hosts", "development-qualified", "ucli.wiki.audit", "synthetic-status-only"),
    Capability("ucli.wiki.audit-drive", ("wiki", "audit-drive"), ("config",), "local-read", "linux-only", "development-qualified", "ucli.wiki.audit-drive", "synthetic-status-only"),
    Capability("ucli.auth.doctor", ("auth", "doctor"), (), "local-read", "linux-only"),
    Capability("ucli.credential.name", ("credential", "name"), ("service", "purpose", "scope"), "local-compute", "supported-hosts", "development-qualified", "ucli.credential.name", "synthetic-status-only"),
    Capability("ucli.crypto.inventory", ("crypto", "inventory"), (), "public-metadata", "supported-hosts"),
    Capability("ucli.crypto.classify", ("crypto", "classify"), ("purpose", "algorithm"), "local-compute", "supported-hosts", "development-qualified", "ucli.crypto.classify", "synthetic-status-only"),
    Capability("ucli.crypto.discover", ("crypto", "discover"), (), "local-read", "linux-only"),
    Capability("ucli.crypto.signatures", ("crypto", "signatures"), (), "local-read", "linux-only"),
    Capability("ucli.crypto.runtime", ("crypto", "runtime"), (), "local-read", "supported-hosts"),
    Capability("ucli.fleet.verify", ("fleet", "verify"), ("root", "approval", "expected_sha256"), "local-read", "linux-amd64"),
    Capability("ucli.fleet.selection", ("fleet", "selection"), ("workspace",), "local-read", "linux-amd64", "development-qualified", "ucli.fleet.selection", "synthetic-status-only"),
    Capability("ucli.fleet.select", ("fleet", "select"), ("workspace", "slot", "approval", "approval_sha256", "expected_state", "--apply"), "explicit-write", "linux-amd64"),
    Capability("ucli.fleet.rollback", ("fleet", "rollback"), ("workspace", "slot", "approval", "approval_sha256", "expected_state", "--apply"), "explicit-write", "linux-amd64"),
    Capability("ucli.fleet.activate", ("fleet", "activate"), ("workspace", "slot", "approval", "approval_sha256", "expected_state", "catalog_sha256", "--apply"), "explicit-write", "linux-amd64"),
    Capability("ucli.fleet.recover", ("fleet", "recover"), ("workspace", "slot", "approval", "approval_sha256", "expected_state", "catalog_sha256", "--apply"), "explicit-write", "linux-amd64"),
    Capability("ucli.fleet.launch-check", ("fleet", "launch-check"), ("workspace", "approval", "expected_state", "catalog_sha256"), "module-mixed", "linux-amd64"),
    Capability("ucli.fleet.rehearse-switch", ("fleet", "rehearse-switch"), ("workspace", "old_sha", "new_sha", "--apply"), "explicit-write", "linux-amd64"),
    Capability("ucli.fleet.rehearse-rollback", ("fleet", "rehearse-rollback"), ("workspace", "old_sha", "new_sha", "--apply"), "explicit-write", "linux-amd64"),
    Capability("ucli.recovery.review", ("recovery", "review"), ("root", "manifest_path", "expected_sha256"), "local-read", "supported-hosts", scope="owner-local-recovery-candidate-review"),
    Capability("ucli.workflow.review", ("workflow", "review"), ("path", "expected_sha256"), "local-read", "supported-hosts", scope="owner-local-workflow-review"),
    Capability("ucli.incident.validate", ("incident", "validate"), ("path",), "local-read", "supported-hosts"),
    Capability("ucli.incident.retain", ("incident", "retain"), ("source", "destination", "--apply"), "explicit-write", "linux-only"),
    Capability("ucli.incident.observe", ("incident", "observe"), ("directory", "operation", "operand", "--apply"), "explicit-write", "linux-only"),
    Capability("ucli.incident.extend", ("incident", "extend"), ("source", "event", "destination", "--apply"), "explicit-write", "linux-only"),
    Capability("ucli.incident.verify-lineage", ("incident", "verify-lineage"), ("manifest", "expected_sha256"), "local-read", "linux-only"),
    Capability("ucli.capability.list", ("capability", "list"), (), "public-metadata", "supported-hosts"),
    Capability("ucli.capability.show", ("capability", "show"), ("capability_id",), "public-metadata", "supported-hosts"),
    Capability("ucli.capability.gaps", ("capability", "gaps"), (), "public-metadata", "supported-hosts"),
    Capability("ucli.capability.summary", ("capability", "summary"), (), "public-metadata", "supported-hosts", "development-qualified", "ucli.capability.summary", "synthetic-status-only"),
    Capability("ucli.capability.review-gaps", ("capability", "review-gaps"), ("path", "expected_sha256"), "local-read", "supported-hosts", "development-qualified", "ucli.capability.review-gaps", "synthetic-status-only"),
    Capability("ucli.capability.review-dev-tools", ("capability", "review-dev-tools"), ("path", "expected_sha256"), "local-read", "supported-hosts", scope="owner-local-static-dev-tools-contract-review"),
    Capability("ucli.capability.review-references", ("capability", "review-references"), ("gap_path", "gap_sha256", "scope_path", "scope_sha256", "receipt_path", "receipt_sha256"), "local-read", "supported-hosts", scope="owner-local-evidence-review"),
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


def summary():
    """Count static source descriptors, not installed or qualified utilities."""
    from collections import Counter

    rows = catalog()["capabilities"]
    modules = [row for row in rows if len(row["command"]) == 1]
    core = [row for row in rows if len(row["command"]) > 1]
    def counts(values):
        return dict(sorted(Counter(values).items()))
    return {
        "schema_version": 1,
        "kind": "public-static-capability-summary",
        "owner": OWNER,
        "ucli_version": __version__,
        "registered_descriptors": len(rows),
        "core_command_leaves": len(core),
        "module_entry_points": len(modules),
        "by_group": counts(row["command"][0] for row in rows),
        "by_risk": counts(row["risk"] for row in rows),
        "by_platform": counts(row["platform"] for row in rows),
        "by_mesh_state": counts(row["mesh"]["state"] for row in rows),
        "production_authorized_descriptors": sum(row["mesh"]["production_authorized"] for row in rows),
        "remote_execution_allowed_descriptors": sum(row["remote_execution_allowed"] for row in rows),
        "installed_state_assessed": False,
        "module_internal_commands_counted": False,
        "release_readiness_assessed": False,
    }
