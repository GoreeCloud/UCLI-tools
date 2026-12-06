"""Exact-source channel dispatch, disposable test signers only."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import install as installer
import package as pkg
from test_package import main as development_fixture, rejected, sign

# Preserve an immutable qualified development source for regression when the
# product moves to a numeric version. Never promote these historical bytes.
DEVELOPMENT_REF = "dace0fb0945b30dc3c690ce38a17a0ca183f81fc"


def exact_version(ref):
    if not re.fullmatch(r"[0-9a-f]{40}", ref):
        raise ValueError("exact full source commit required")
    layout = pkg.source_layout(ref)
    content = pkg.command("git", "show", ref + ":" + (layout / "main.go").as_posix()).decode()
    versions = re.findall(r'^const version = "([^"]+)"$', content, re.M)
    if len(versions) != 1:
        raise ValueError("expected exactly one source version")
    return versions[0]


def stable_candidate(ref, version):
    pkg.version_names(version, "stable")
    with tempfile.TemporaryDirectory(prefix="gcadm-exact-stable-fixture-") as tmp:
        d = Path(tmp)
        a, b = d / "first", d / "repeat"
        pkg.build(ref, a, "stable", version)
        pkg.build(ref, b, "stable", version)
        names = sorted(p.name for p in a.iterdir())
        assert len(names) == 5 and names == sorted(p.name for p in b.iterdir())
        for n in names:
            assert pkg.bounded(a / n) == pkg.bounded(b / n)
        print("PASS exact numeric-version candidate reproducible, all platforms and source")
        key = d / "fixture-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True, capture_output=True, timeout=10)
        trust = d / "fixture-trust"
        trust.write_text('fixture namespaces="' + pkg.STABLE_NAMESPACE + '" ' + key.with_suffix(".pub").read_text())
        def verify():
            return pkg.verify(a, trust, "fixture", ref, channel="stable", expected_version=version)
        rejected(verify)
        sign(a, key, pkg.NAMESPACE); rejected(verify)
        sign(a, key, pkg.STABLE_NAMESPACE); verify()
        rejected(pkg.verify, a, trust, "fixture", ref)
        rejected(pkg.verify, a, trust, "fixture", "0" * 40, None, "stable", version)
        target = pkg.version_names(version, "stable")[0]
        artifact = a / target
        orig = artifact.read_bytes(); artifact.write_bytes(orig + b"tampered")
        rejected(verify); artifact.write_bytes(orig)
        prefix = d / "stable-install"
        installer.initialize(prefix, "stable")
        def activate(current):
            return installer.activate(prefix, a, trust, "fixture", ref, current, "stable", version)
        release = activate("none")
        assert installer.status(prefix, "stable") == release
        assert subprocess.check_output([str(prefix / "current/gc-adm"), "version"], text=True, timeout=5).strip() == version
        rejected(activate, "none")
        installer.deactivate(prefix, release, "stable")
        assert activate("none") == release
        installer.deactivate(prefix, release, "stable")
        assert installer.status(prefix, "stable") == "none"
    assert not d.exists()
    print("EXACT_STABLE_CANDIDATE_FIXTURE_PASS; no owner signature, release, or default installation")


def main(ref):
    os.umask(0o077)
    version = exact_version(ref)
    if version.endswith("-dev"):
        pkg.version_names(version, "development")
        development_fixture(ref)
    else:
        pkg.version_names(version, "stable")
        development_fixture(DEVELOPMENT_REF)
        stable_candidate(ref, version)


if __name__ == "__main__":
    assert len(sys.argv) == 2
    main(sys.argv[1])
