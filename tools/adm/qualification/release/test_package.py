"""Disposable signed-release regression. Never uses an existing signing key."""
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

import package as pkg


def rejected(func, *args):
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            func(*args)
    except (ValueError, OSError, TypeError, KeyError, subprocess.SubprocessError):
        return
    raise AssertionError("unsafe operation accepted")


def sign(root, key, namespace=pkg.NAMESPACE):
    sig = root / (pkg.MANIFEST + ".sig")
    sig.unlink(missing_ok=True)
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace,
                    str(root / pkg.MANIFEST)], check=True, capture_output=True, timeout=10)


def main(ref):
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="gcadm-release-qualification-") as tmp:
        d = Path(tmp)
        a, b = d / "a", d / "b"
        pkg.build(ref, a)
        pkg.build(ref, b)
        files = sorted(p.name for p in a.iterdir())
        assert len(files) == 5 and files == sorted(p.name for p in b.iterdir())
        for name in files:
            assert pkg.bounded(a / name) == pkg.bounded(b / name), name
        print("PASS reproducible three binary packages, source archive and manifest")
        manifest = pkg.bounded(a / pkg.MANIFEST)
        obj = json.loads(manifest)
        names = pkg.version_names(obj["version"])
        layout, raw = pkg.source_archive(ref)
        assert obj["source_commit"] == ref
        assert gzip.decompress(pkg.bounded(a / names[-1])) == raw
        with tarfile.open(a / names[-1], "r:gz") as t:
            source_names = set(t.getnames())
            assert (layout / "main.go").as_posix() in source_names
            assert (layout / "go.mod").as_posix() in source_names
            if layout != Path("."):
                assert all(n == "tools" or n == "tools/adm" or n.startswith("tools/adm/") for n in source_names)
                assert "tools/documentor" not in source_names
            else:
                # Exact historical archive format remains unchanged.
                assert raw == pkg.command("git", "archive", "--format=tar", ref)
        print("PASS exact source commit and scoped archive layout")
        for name in names[:-1]:
            with tarfile.open(a / name, "r:gz") as t:
                members = t.getmembers()
                assert all(m.isfile() and m.uid == m.gid == m.mtime == 0 for m in members)
                assert all(not m.name.startswith("/") and ".." not in Path(m.name).parts for m in members)
                assert {"gc-adm", "README.md", "LICENSE", "notices/Go-LICENSE", "notices/Go-PATENTS"} <= set(t.getnames())
                assert t.getmember("gc-adm").mode == 0o755
        print("PASS package layout and license notices")
        key = d / "fixture-key"
        wrong = d / "wrong-key"
        for k in (key, wrong):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k)],
                           check=True, capture_output=True, timeout=10)
        trust = d / "allowed"
        trust.write_text('fixture namespaces="' + pkg.NAMESPACE + '" ' + key.with_suffix(".pub").read_text())
        verify = lambda: pkg.verify(a, trust, "fixture", ref)
        rejected(verify)
        print("PASS unsigned package rejected")
        sign(a, key)
        verify()
        rejected(pkg.verify, a, trust, "other", ref)
        rejected(pkg.verify, a, trust, "fixture", "0" * 40)
        print("PASS wrong principal and source refused")
        sign(a, wrong)
        rejected(verify)
        sign(a, key, "wrong-purpose")
        rejected(verify)
        sign(a, key)
        print("PASS untrusted signer and wrong namespace refused")
        artifact = a / names[0]
        original = pkg.bounded(artifact)
        artifact.write_bytes(original + b"tampered")
        rejected(verify)
        artifact.write_bytes(original)
        artifact.unlink()
        artifact.symlink_to(b / names[0])
        rejected(verify)
        artifact.unlink()
        artifact.write_bytes(original)
        print("PASS tampered and symlink artifacts refused")
        mf = a / pkg.MANIFEST
        mf.write_bytes(manifest + b" ")
        rejected(verify)
        sign(a, key)
        rejected(verify)
        mf.write_bytes(manifest.replace(b'"schema":1', b'"schema":1,"schema":1'))
        sign(a, key)
        rejected(verify)
        mf.write_bytes(manifest)
        sign(a, key)
        verify()
        shutil.copyfile(trust, a / "untrusted-allowed")
        rejected(pkg.verify, a, a / "untrusted-allowed", "fixture", ref)
        rejected(pkg.build, ref, a)
        print("PASS manifest tampering, signed noncanonical/duplicate fields, bundled trust and existing output refused")
        from test_stable_channel import exercise as stable_exercise
        stable_exercise(d, a, ref, key, trust, rejected, sign)
        from test_install import exercise
        exercise(d, a, key, wrong, trust, ref, rejected, sign)
    assert not d.exists()
    print("RELEASE_FIXTURE_PASS; disposable signing keys and packages removed")


if __name__ == "__main__":
    assert len(sys.argv) == 2
    main(sys.argv[1])
