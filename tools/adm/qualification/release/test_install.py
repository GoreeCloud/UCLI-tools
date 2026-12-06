"""Private installation/rotation fixture; called by test_package.py."""
import os
from pathlib import Path
import subprocess

import install as installer
import package as pkg


def exercise(d, bundle, old_key, new_key, trust, ref, rejected, sign):
    prior_ref = "6221190abf37a4f1e5e6dddc04c0c350583f07c6"
    if ref == prior_ref:
        prior_ref = "33459e5d03c4371dc5ac906702e23ab80b9d0672"
    prior = d / "prior-package"
    pkg.build(prior_ref, prior)
    sign(prior, old_key)
    sign(bundle, new_key)
    old_line = 'fixture namespaces="' + pkg.NAMESPACE + '" ' + old_key.with_suffix(".pub").read_text()
    new_line = 'fixture namespaces="' + pkg.NAMESPACE + '" ' + new_key.with_suffix(".pub").read_text()
    trust.write_text(old_line + new_line)
    prefix = d / "install"
    installer.initialize(prefix)
    rejected(installer.initialize, prefix)
    assert installer.status(prefix) == "none"
    # A separate sentinel represents unrelated user data; never pass it in.
    sentinel = d / "untouched"
    sentinel.write_text("preserve")
    def activate(b, source, current):
        return installer.activate(prefix, b, trust, "fixture", source, current)
    old = activate(prior, prior_ref, "none")
    assert installer.status(prefix) == old
    assert subprocess.check_output([str(prefix / "current/gc-adm"), "version"], text=True, timeout=5).strip() == "0.6.3-dev"
    rejected(activate, bundle, ref, "none")
    assert installer.status(prefix) == old
    new = activate(bundle, ref, old)
    assert new != old and installer.status(prefix) == new
    assert (prefix / old / "gc-adm").is_file()
    assert subprocess.check_output([str(prefix / "current/gc-adm"), "version"], text=True, timeout=5).strip() == "0.6.3-dev"
    print("PASS verified initial install, compare-and-swap upgrade and retained previous release")
    assert activate(prior, prior_ref, new) == old
    assert installer.status(prefix) == old
    assert activate(bundle, ref, old) == new
    # Revocation fixture: independent trust file changes, not bundled trust.
    trust.write_text(new_line)
    rejected(activate, prior, prior_ref, new)
    assert installer.status(prefix) == new
    print("PASS explicit signed rollback and revoked-signer rollback refusal")
    # Restore dual trust only within the disposable fixture.
    trust.write_text(old_line + new_line)
    binary = prefix / old / "gc-adm"
    original = binary.read_bytes()
    binary.write_bytes(original + b"tampered")
    rejected(activate, prior, prior_ref, new)
    assert installer.status(prefix) == new
    binary.write_bytes(original)
    with installer.locked(prefix):
        rejected(installer.status, prefix)
    rejected(installer.deactivate, prefix, old)
    assert installer.status(prefix) == new
    installer.deactivate(prefix, new)
    assert installer.status(prefix) == "none"
    assert (prefix / old / "gc-adm").is_file() and (prefix / new / "gc-adm").is_file()
    assert sentinel.read_text() == "preserve"
    print("PASS modified retained release, concurrent lock and stale removal refused; safe deactivation preserves retained files")
    # Never write any archive member to a filesystem during these negatives.
    _, data = pkg.verify(bundle, trust, "fixture", ref, selected_target=installer.local_target())
    files = installer.package_files(data, installer.local_target())
    bad = {name:(blob, 0o755 if name=="gc-adm" else 0o644) for name,blob in files.items()}
    bad["../escape"] = (b"bad", 0o644)
    rejected(installer.package_files, pkg.archive(bad), installer.local_target())
    bad.pop("../escape")
    bad["gc-adm"] = (b"not an executable",0o755)
    rejected(installer.package_files, pkg.archive(bad), installer.local_target())
    print("PASS archive path and wrong executable architecture refused")
    print("INSTALL_AND_TRUST_ROTATION_FIXTURE_PASS")
