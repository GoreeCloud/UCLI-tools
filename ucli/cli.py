"""One consistent command tree with structured output."""
import argparse
import json
import sys
from .modules import dispatch
from . import __version__, files, system, text, registry, manifest, wiki, headless, credential, crypto, crypto_native, fleet, selection, activation, launcher_rehearsal, zip_audit, gap_review, reference_review, proof, safeexec, doctor, flow, rewind, safeexec_apply, mount_guard, safeexec_observe, incident, incident_retention, incident_observation, incident_extension, incident_lineage, auth

def parser():
    p=argparse.ArgumentParser(prog="ucli",description="Ultimate Command Line Tools — One command. Many capabilities.")
    p.add_argument("--version",action="version",version=__version__)
    groups=p.add_subparsers(dest="group",required=True)
    def group(name, description):
        return groups.add_parser(name,help=description).add_subparsers(dest="action",required=True)
    def add(g,name,help,fn,args=(),apply=False):
        c=g.add_parser(name,help=help,description=help)
        for arg in args:
            c.add_argument(arg)
        if apply:
            c.add_argument("--apply",action="store_true",help="perform exclusive destination creation")
        c.set_defaults(fn=fn,params=args,mutates=apply)
    f=group("file","file inspection, storage and safe copying")
    add(f,"stat","inspect file metadata",files.inspect,("path",))
    add(f,"hash","compute SHA-256",files.digest,("path",))
    add(f,"copy-plan","preview digest-bound advisory copy plan; never apply",safeexec.copy_plan,("source","destination"))
    add(f,"copy-recheck","recheck advisory copy plan digest; never apply",safeexec.recheck_copy,("source","destination","expected_plan_sha256"))
    add(f,"copy-reviewed","preview or explicitly apply a reviewed Linux private-workspace copy",safeexec_apply.copy_reviewed,("source","destination","expected_plan_sha256"),True)
    add(f,"copy-observe","observe interrupted reviewed copy without repair",safeexec_observe.observe,("source","destination","expected_plan_sha256"))
    add(f,"copy-witness","compare independently retained local copy continuity evidence",safeexec_observe.witness,("source","destination","expected_plan_sha256","expected_witness_sha256"))
    add(f,"verify-hash","verify regular-file SHA-256 against an independently trusted digest",proof.verify_file,("path","expected_sha256"))
    add(f,"find","find regular files by filename glob",files.find,("root","pattern"))
    add(f,"usage","summarize logical bytes and largest files",files.usage,("root",))
    add(f,"duplicates","group potential duplicates by size and SHA-256",files.duplicates,("root",))
    add(f,"compare","compare two files by SHA-256 and size",files.compare,("left","right"))
    add(f,"copy","preview or create a new copy; never overwrite",files.copy,("source","destination"),True)
    add(f,"manifest","emit a bounded regular-file SHA-256 tree manifest",manifest.snapshot,("root",))
    add(f,"zip-audit","preflight ZIP metadata without extracting or showing names",zip_audit.audit,("path",))
    add(f,"verify-manifest","compare a tree with an existing manifest",manifest.verify,("root","manifest_path"))
    s=group("system","local platform and resource inspection")
    add(s,"info","show OS and CPU count",system.info)
    add(s,"disk","show filesystem capacity",system.disk,("path",))
    add(s,"mount-check","inspect an expected private writable Linux mount",mount_guard.check,("mount_path","expected_uuid","export_path"))
    add(s,"doctor","observe local resource capacity; no health certification or repairs",doctor.resources,("path",))
    add(s,"memory","show Linux RAM and swap",system.memory)
    pk=group("package","package-manager discovery")
    add(pk,"detect","detect installed package managers without executing them",system.packages)
    n=group("network","offline network data utilities")
    add(n,"ip","classify an IP address without network access",system.ip,("address",))
    t=group("text","UTF-8 text and JSON")
    add(t,"count","count lines, words and characters",text.count,("path",))
    add(t,"json-check","validate JSON syntax",text.json_check,("path",))
    add(t,"json-format","format JSON to stdout",text.json_format,("path",))
    w=group("wiki","bounded read-only documentation integrity audit")
    add(w,"audit","verify a private Markdown snapshot against an approved manifest",wiki.audit,("root","manifest"))
    add(w,"audit-opencloud","headless owner-local read-only OpenCloud wiki audit",headless.audit_opencloud,("config",))
    au=group("auth","read-only headless authentication preflight; no credentials or privileged operations")
    add(au,"doctor","inspect local TPM, host-key metadata, Secure Boot and native mount adapter availability; not service readiness",auth.doctor)
    cr=group("credential","local non-secret credential label recommendations; never enter secret values")
    add(cr,"name","recommend a vault entry name from NON-SECRET service label, purpose code and scope label (- for none); shell history and argv may be visible",credential.recommend,("service","purpose","scope"))
    q=group("crypto","offline cryptographic reference classification and runtime metadata; not a security verdict")
    add(q,"inventory","list static algorithm references; does not scan hosts",crypto.inventory)
    add(q,"classify","classify a NON-SECRET algorithm identifier by purpose; never pass keys or credentials",crypto.classify,("purpose","algorithm"))
    add(q,"runtime","show Python TLS library metadata; no service or capability probe",crypto.runtime)
    add(q,"discover","Linux-only isolated native algorithm listings; no live connection",crypto_native.discover)
    add(q,"signatures","Linux-only isolated native post-quantum signature listings; no key access",crypto_native.signatures)
    fl=group("fleet","local fleet verification and transactional selection")
    add(fl,"verify","compare staged bundle with independently approved manifest",fleet.verify,("root","approval","expected_sha256"))
    add(fl,"selection","inspect local selection state",selection.status,("workspace",))
    add(fl,"select","preview or commit local release selection metadata",selection.select,("workspace","slot","approval","approval_sha256","expected_state"),True)
    add(fl,"rollback","preview or restore retained local release selection",selection.rollback,("workspace","slot","approval","approval_sha256","expected_state"),True)
    add(fl,"activate","verify and smoke-test before committing release selection",activation.activate,("workspace","slot","approval","approval_sha256","expected_state","catalog_sha256"),True)
    add(fl,"recover","verify and smoke-test previous release before restoring selection",activation.recover,("workspace","slot","approval","approval_sha256","expected_state","catalog_sha256"),True)
    add(fl,"launch-check","execute fixed checks through verified selected release",activation.launch_check,("workspace","approval","expected_state","catalog_sha256"))
    add(fl,"rehearse-switch","preview or switch private launcher fixture",launcher_rehearsal.switch,("workspace","old_sha","new_sha"),True)
    add(fl,"rehearse-rollback","preview or restore private launcher fixture",launcher_rehearsal.rollback,("workspace","old_sha","new_sha"),True)
    rec=group("recovery","offline recovery candidate review; no restoration")
    add(rec,"review","compare a staged tree to a digest-bound manifest; never restore",rewind.review,("root","manifest_path","expected_sha256"))
    wf=group("workflow","offline dependency plan review; no execution")
    add(wf,"review","validate a digest-bound workflow DAG without executing stages",flow.review,("path","expected_sha256"))
    i=group("incident","private incident record validation")
    add(i,"validate","validate a bounded incident record without echoing contents",incident.validate,("path",))
    add(i,"retain","preview or exclusively retain a private validated incident record (Linux only)",incident_retention.retain,("source","destination"),True)
    add(i,"observe","preview or explicitly observe one supported local read-only check and retain failures (Linux only)",incident_observation.observe,("directory","operation","operand"),True)
    add(i,"extend","preview or exclusively publish a validated incident follow-up snapshot (Linux only)",incident_extension.extend,("source","event","destination"),True)
    add(i,"verify-lineage","verify private incident snapshots against an independent manifest digest (Linux only)",incident_lineage.verify,("manifest","expected_sha256"))
    c=group("capability","public capability inventory and Mesh qualification gaps")
    add(c,"list","list registered capability metadata",registry.catalog)
    add(c,"show","describe an exact capability ID",registry.describe,("capability_id",))
    add(c,"gaps","list missing Mesh development qualifications",registry.gaps)
    add(c,"summary","count static source capabilities; not installed or release readiness",registry.summary)
    add(c,"review-gaps","review private gap-record structure; not evidence verification",gap_review.review,("path","expected_sha256"))
    add(c,"review-references","compare scoped reference observations; not provider authentication",reference_review.review,("gap_path","gap_sha256","scope_path","scope_sha256","receipt_path","receipt_sha256"))
    groups.add_parser("documentor",help="UCLI document creation and editing module")
    groups.add_parser("adm",help="UCLI advanced download management module")
    return p

def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("documentor","adm"):
        return dispatch(argv[0],argv[1:])
    args=parser().parse_args(argv)
    params=[getattr(args,name) for name in args.params]
    try:
        result=args.fn(*params,**({"apply":args.apply} if args.mutates else {}))
        print(json.dumps(result,ensure_ascii=True,indent=2,allow_nan=False))
        return 1 if (args.fn is manifest.verify and not result["matches"]) or (args.fn in (wiki.audit, headless.audit_opencloud, fleet.verify, zip_audit.audit, gap_review.review, reference_review.review, proof.verify_file, safeexec.recheck_copy, doctor.resources, rewind.review, safeexec_apply.copy_reviewed, mount_guard.check, safeexec_observe.observe, safeexec_observe.witness) and not result["ok"]) or (args.fn is incident.validate and not result["valid"]) or (args.fn in (incident_retention.retain, incident_observation.observe, incident_extension.extend, incident_lineage.verify) and not result["ok"]) else 0
    except (OSError,ValueError,RecursionError) as error:
        print("ucli: "+json.dumps(str(error),ensure_ascii=True),file=sys.stderr)
        return 1
