"""Disposable channel-separation qualification; never uses owner keys."""
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

import install as installer
import package as pkg


def exercise(d, dev, dev_ref, key, dev_trust, rejected, sign):
    version = "0.0.0"  # synthetic version, never distributed
    rejected(pkg.build, dev_ref, d / "missing-version", "stable")
    rejected(pkg.build, dev_ref, d / "dev-as-stable", "stable", version)
    rejected(pkg.verify, dev, dev_trust, "fixture", dev_ref, None, "stable", version)
    rejected(pkg.version_names, "0.6.3-dev", "stable")
    rejected(pkg.version_names, "00.6.3", "stable")
    rejected(pkg.version_names, version, "development")
    # Separate disposable Git repository: compile an actual synthetic
    # numeric-version source, not merely rename development archive files.
    src = d / "synthetic-source"
    src.mkdir(mode=0o700)
    layout, raw = pkg.source_archive(dev_ref)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as t:
        assert all(m.isfile() or m.isdir() for m in t)
        t.extractall(src, filter="data")
    module = src / layout
    # Use the inspected qualification implementation under test, while the
    # native source comes from the exact reviewed development commit.
    p = module / "qualification/release/package.py"
    p.write_bytes((pkg.ROOT / "qualification/release/package.py").read_bytes())
    main = module / "main.go"
    content, count = re.subn(r'^const version = "[^"]+"$', 'const version = "' + version + '"', main.read_text(), flags=re.M)
    assert count == 1
    main.write_text(content)
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_CONFIG_COUNT="0", GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")
    def git(*args):
        return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *args], cwd=src, env=env)
    git("init", "-q"); git("add", "."); git("commit", "-qm", "Synthetic channel qualification only")
    ref = git("rev-parse", "HEAD").decode().strip()
    bundle = d / "stable-fixture"
    subprocess.run(["python3", "-B", str(p), "build", "--source-ref", ref, "--output", str(bundle),
                    "--channel", "stable", "--expected-version", version], check=True, timeout=240)
    trust = d / "stable-trust"
    trust.write_text('fixture namespaces="' + pkg.STABLE_NAMESPACE + '" ' + key.with_suffix(".pub").read_text())
    def verify():
        return pkg.verify(bundle, trust, "fixture", ref, channel="stable", expected_version=version)
    rejected(verify)
    sign(bundle, key, pkg.NAMESPACE)
    rejected(verify)
    sign(bundle, key, pkg.STABLE_NAMESPACE)
    verify()
    rejected(pkg.verify, bundle, dev_trust, "fixture", ref, None, "stable", version)
    rejected(pkg.verify, bundle, trust, "fixture", ref, None, "stable")
    rejected(pkg.verify, bundle, trust, "fixture", ref, None, "stable", "0.0.1")
    rejected(pkg.verify, bundle, trust, "fixture", ref)
    # Even a correctly signed Stable-purpose manifest cannot claim development.
    mf = bundle / pkg.MANIFEST
    original = mf.read_bytes()
    obj = json.loads(original); obj["channel"] = "development"
    mf.write_bytes(pkg.canonical(obj)); sign(bundle, key, pkg.STABLE_NAMESPACE)
    rejected(verify)
    mf.write_bytes(original); sign(bundle, key, pkg.STABLE_NAMESPACE)
    prefix = d / "stable-prefix"
    installer.initialize(prefix, "stable")
    rejected(installer.status, prefix)
    dev_prefix = d / "development-prefix"
    installer.initialize(dev_prefix)
    rejected(installer.status, dev_prefix, "stable")
    rejected(installer.activate, prefix, dev, dev_trust, "fixture", dev_ref, "none", "stable", version)
    rejected(installer.activate, dev_prefix, bundle, trust, "fixture", ref, "none", "stable", version)
    assert installer.status(prefix, "stable") == "none"
    release = installer.activate(prefix, bundle, trust, "fixture", ref, "none", "stable", version)
    assert installer.status(prefix, "stable") == release
    assert subprocess.check_output([str(prefix / "current/gc-adm"), "version"], text=True, timeout=5).strip() == version
    rejected(installer.deactivate, prefix, release)
    installer.deactivate(prefix, release, "stable")
    assert installer.status(prefix, "stable") == "none"
    print("STABLE_CHANNEL_FIXTURE_PASS: actual synthetic version build, purpose/version/channel/prefix denial, native activation and deactivation")
