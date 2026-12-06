"""One consistent command tree with structured output."""
import argparse
import json
import sys
from .modules import dispatch
from . import __version__, files, system, text, registry, manifest, wiki, headless, credential, sandbox, crypto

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
    add(f,"find","find regular files by filename glob",files.find,("root","pattern"))
    add(f,"usage","summarize logical bytes and largest files",files.usage,("root",))
    add(f,"duplicates","group potential duplicates by size and SHA-256",files.duplicates,("root",))
    add(f,"compare","compare two files by SHA-256 and size",files.compare,("left","right"))
    add(f,"copy","preview or create a new copy; never overwrite",files.copy,("source","destination"),True)
    add(f,"manifest","emit a bounded regular-file SHA-256 tree manifest",manifest.snapshot,("root",))
    add(f,"verify-manifest","compare a tree with an existing manifest",manifest.verify,("root","manifest_path"))
    s=group("system","local platform and resource inspection")
    add(s,"info","show OS and CPU count",system.info)
    add(s,"disk","show filesystem capacity",system.disk,("path",))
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
    cr=group("credential","local non-secret credential label recommendations; never enter secret values")
    add(cr,"name","recommend a vault entry name from NON-SECRET service label, purpose code and scope label (- for none); shell history and argv may be visible",credential.recommend,("service","purpose","scope"))
    sb=group("sandbox","local offline ephemeral Linux isolation (reviewed commands only)")
    add(sb,"status","probe the native sandbox backend and isolation",sandbox.status)
    run=sb.add_parser("run",help="run a reviewed system command in a disposable sandbox")
    run.add_argument("command",nargs=argparse.REMAINDER)
    run.set_defaults(fn=sandbox.run,params=("command",),mutates=False)
    ws=sb.add_parser("workspace",help="run against a private curated read-only snapshot")
    ws.add_argument("root")
    ws.add_argument("command",nargs=argparse.REMAINDER)
    ws.set_defaults(fn=sandbox.workspace,params=("root","command"),mutates=False)
    add(sb,"python-check","compile reviewed Python source in the read-only sandbox (no imports)",sandbox.python_check,("root",))
    add(sb,"python-test","compile and run reviewed offline Python unittest fixtures",sandbox.python_test,("root",))
    add(sb,"wheel-check","inspect one reviewed pure-Python wheel offline without installing",sandbox.wheel_check,("root",))
    exp=sb.add_parser("export",help="preview or explicitly export reviewed stdout bytes into a new private .bin file")
    exp.add_argument("--apply",action="store_true",help="run and create new file; never overwrite; place before ROOT")
    exp.add_argument("root")
    exp.add_argument("destination")
    exp.add_argument("command",nargs=argparse.REMAINDER)
    exp.set_defaults(fn=sandbox.export,params=("root","destination","command"),mutates=True)
    add(sb,"monitor","observe aggregate local sandbox lifecycle counts without executing or repairing",sandbox.monitor)
    add(sb,"wheel-build","preview or build a small dependency-free reviewed Python wheel",sandbox.wheel_build,("root","destination"),True)
    q=group("crypto","offline cryptographic reference classification and runtime metadata; not a security verdict")
    add(q,"inventory","list static algorithm references; does not scan hosts",crypto.inventory)
    add(q,"classify","classify a NON-SECRET algorithm identifier by purpose; never pass keys or credentials",crypto.classify,("purpose","algorithm"))
    add(q,"runtime","show Python TLS library metadata; no service or capability probe",crypto.runtime)
    c=group("capability","public capability inventory and Mesh qualification gaps")
    add(c,"list","list registered capability metadata",registry.catalog)
    add(c,"show","describe an exact capability ID",registry.describe,("capability_id",))
    add(c,"gaps","list missing Mesh development qualifications",registry.gaps)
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
        return 1 if (args.fn is manifest.verify and not result["matches"]) or (args.fn in (wiki.audit, headless.audit_opencloud) and not result["ok"]) or (args.fn is sandbox.status and not result["available"]) or (args.fn in (sandbox.run, sandbox.workspace, sandbox.python_check, sandbox.python_test, sandbox.wheel_check, sandbox.export, sandbox.monitor, sandbox.wheel_build) and not result["ok"]) else 0
    except (OSError,ValueError,RecursionError) as error:
        print("ucli: "+json.dumps(str(error),ensure_ascii=True),file=sys.stderr)
        return 1
