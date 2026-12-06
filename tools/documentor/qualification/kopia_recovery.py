"""Disposable local Kopia recovery drill; never connects to existing repositories."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
from documentor.workspace import Workspace

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--core-only",action="store_true",help="Exercise three managed formats without optional PPTX")
    options=parser.parse_args()
    exe=shutil.which("kopia")
    if not exe:
        raise RuntimeError("Kopia executable not installed")
    with tempfile.TemporaryDirectory(prefix="documentor-kopia-qa-") as d:
        root=Path(d)
        workspace=root/"workspace"
        workspace.mkdir(mode=0o700)
        repo=root/"repository"
        repo.mkdir(mode=0o700)
        restore=root/"restored"
        key=secrets.token_bytes(32)
        ws=Workspace(workspace,history_key=key)
        try:
            fixtures={
                "synthetic.docx":"# Private test\n**Original**",
                "synthetic.odt":"# Private test\n**Original**",
                "synthetic.xlsx":json.dumps({"sheets":[{"name":"Test","rows":[["Item"],["Original"]]}]}),
                "synthetic.pptx":json.dumps({"slides":[{"title":"Original","body":["Synthetic"]}]}),
            }
            if options.core_only:
                del fixtures["synthetic.pptx"]
            revisions={}
            for name,source in fixtures.items():
                initial=ws.create(name,source,managed=True)["revision"]
                original=(workspace/name).read_bytes()
                changed=ws.replace(name,initial,"Original","Revised")["revision"]
                revisions[name]=(initial,original,changed)
        finally:
            ws.close()
        env={k:v for k,v in os.environ.items() if not k.startswith("KOPIA_")}
        env.update(KOPIA_PASSWORD=secrets.token_urlsafe(32),KOPIA_CONFIG_PATH=str(root/"repository.config"),KOPIA_CACHE_DIRECTORY=str(root/"cache"))
        def kopia(*args):
            r=subprocess.run([exe,"--config-file="+str(root/"repository.config"),"--log-dir="+str(root/"logs"),*args],env=env,capture_output=True,text=True,timeout=120)
            if r.returncode:
                raise RuntimeError("Isolated Kopia command failed: "+args[0]+" / exit "+str(r.returncode)+" / "+r.stderr.replace(env["KOPIA_PASSWORD"],"[redacted]")[:1200])
            return r.stdout
        kopia("repository","create","filesystem","--path="+str(repo),"--no-persist-credentials","--no-use-keyring")
        kopia("snapshot","create",str(workspace),"--no-progress")
        snapshots=json.loads(kopia("snapshot","list","--json",str(workspace)))
        assert isinstance(snapshots,list) and len(snapshots)==1
        snap=snapshots[0]
        root_id=snap["rootEntry"]["obj"]
        kopia("snapshot","verify","--directory-id="+root_id,"--verify-files-percent=100","--parallel=2","--file-parallelism=2")
        # Fresh independent repository copy and config/cache, never reuse
        # the original connection or mutate the original backup.
        kopia("repository","disconnect")
        replica=root/"replica"
        shutil.copytree(repo,replica)
        def inventory(p):
            return {str(f.relative_to(p)):hashlib.sha256(f.read_bytes()).hexdigest() for f in p.rglob("*") if f.is_file()}
        original_repository=inventory(repo)
        assert original_repository and inventory(replica)==original_repository
        env.update(KOPIA_CACHE_DIRECTORY=str(root/"replica-cache"))
        kopia("repository","connect","filesystem","--path="+str(replica),"--readonly","--no-persist-credentials","--no-use-keyring","--no-check-for-updates")
        kopia("snapshot","verify","--directory-id="+root_id,"--verify-files-percent=100","--parallel=2","--file-parallelism=2")
        kopia("snapshot","restore",root_id,str(restore),"--no-overwrite-files","--no-overwrite-directories","--no-overwrite-symlinks","--parallel=2")
        assert inventory(repo)==original_repository
        assert inventory(replica)==original_repository
        assert inventory(workspace)==inventory(restore)
        assert len(inventory(restore))==2*len(revisions)
        ws=Workspace(restore,history_key=key)
        try:
            for name,(initial,original,changed) in revisions.items():
                assert ws.read(name)["revision"]==changed
                ws.restore(name,changed,initial)
                assert (restore/name).read_bytes()==original
        finally:
            ws.close()
        print(f"PASS Kopia disconnected encrypted replica, fresh read-only connection, full snapshot verification, {2*len(revisions)} exact restored files, {len(revisions)} managed Office revision recoveries; both repository copies unchanged",flush=True)

if __name__=="__main__": main()
