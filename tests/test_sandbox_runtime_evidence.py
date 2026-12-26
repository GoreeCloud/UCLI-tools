import subprocess
import unittest
from unittest.mock import patch

from tools import sandbox_runtime_evidence as evidence


class EvidenceTests(unittest.TestCase):
    def test_owner_rejects_ambiguous_or_wrong_path(self):
        for answer in ("coreutils, other: /usr/bin/env\n",
                       "coreutils: /usr/bin/env\nother: /usr/bin/env\n",
                       "coreutils: /usr/bin/other\n"):
            with patch.object(evidence,"command",return_value=answer):
                with self.assertRaises(ValueError):
                    evidence.owner("/usr/bin/env")
        with patch.object(evidence,"command",return_value="coreutils: /usr/bin/env\n"):
            self.assertEqual(evidence.owner("/usr/bin/env"),"coreutils")

    def test_package_mismatch_and_uninstalled_refused(self):
        for answers in (["config-files\tcoreutils\t9.4\tamd64\n"],
                        ["installed\tother\t9.4\tamd64\n"],
                        ["installed\tcoreutils\t9.4\tamd64\n","modified\n"]):
            with patch.object(evidence,"command",side_effect=answers):
                with self.assertRaises(ValueError):
                    evidence.package_record("coreutils")
        with patch.object(evidence,"command",side_effect=["installed\tcoreutils\t9.4\tamd64\n",""]):
            result=evidence.package_record("coreutils")
        self.assertEqual(result["version"],"9.4")
        self.assertTrue(result["database_integrity_checked"])

    def test_failed_command_and_stderr_refuse(self):
        for code,out,err in ((1,b"",b""),(0,b"",b"warning"),(0,b"x"*65537,b"")):
            with patch.object(evidence.subprocess,"run",return_value=subprocess.CompletedProcess([],code,out,err)):
                with self.assertRaises(ValueError):
                    evidence.command(["/usr/bin/dpkg","-V","coreutils"])

    def test_collection_drift_and_scope(self):
        binary={"resolved":"/usr/bin/env","sha256":"a"*64,"bytes":10}
        with patch.object(evidence.sys,"platform","linux"),patch.object(evidence.os,"getuid",return_value=1000,create=True),patch.object(evidence,"CORE",{"/usr/bin/env":"coreutils"}),patch.object(evidence,"trusted_path"),patch.object(evidence,"owner",return_value="coreutils"),patch.object(evidence,"package_record",return_value={"name":"coreutils"}):
            with patch.object(evidence,"fingerprint",side_effect=[binary,dict(binary,sha256="b"*64)]):
                with self.assertRaises(ValueError):
                    evidence.collect("core")
            with patch.object(evidence,"fingerprint",return_value=binary):
                result=evidence.collect("core")
            self.assertFalse(result["upstream_authenticated"])
            self.assertFalse(result["signature_verified"])
            self.assertFalse(result["production_authorized"])


if __name__=="__main__":
    unittest.main()
