"""Private signed-policy lifecycle prototype; no remote or deployment authority."""
from . import signed_managed_launcher as ml, activation, native_guard
from . import artifact_selection as selection

def admit(workspace, policy, policy_sha256, slot):
    native_guard.reject_injection_environment()
    allowed = ml._policy(policy, policy_sha256)
    if slot not in allowed["releases"]:
        raise ValueError("release outside signed policy")
    ref = {"slot":slot,"approval_sha256":allowed["releases"][slot]["approval_sha256"],"source_commit":allowed["releases"][slot]["source_commit"]}
    with selection._locked(workspace) as (root, _):
        ml._signed_ref(root, ref, allowed)
    return {"signature_verified":True,"payload_verified":True,"activation_authorized":False}

def change(workspace, policy, policy_sha256, slot, expected_state, apply=False, rollback=False):
    # This controller is a distinct entrypoint; legacy metadata APIs are not
    # security boundaries. All execution must use the signed launcher.
    native_guard.reject_injection_environment()
    allowed = ml._policy(policy, policy_sha256)
    if slot not in allowed["releases"]:
        raise ValueError("release outside signed policy")
    approval_sha = allowed["releases"][slot]["approval_sha256"]
    from pathlib import Path
    approval = Path(workspace) / "approvals" / (slot + ".json")
    def before_commit(root, ref):
        approved, _ = ml._signed_ref(root, ref, allowed)
        if not apply:
            return None
        health = activation._probe(root, ref, approved["catalog_sha256"])
        ml._signed_ref(root, ref, allowed)
        return health
    return selection._change(workspace, slot, approval, approval_sha,
                             expected_state, apply, rollback, before_commit=before_commit,source_commit=allowed["releases"][slot]["source_commit"])
