import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor import cloud, formats
from documentor.cli import cloud_dispatch, cloud_tools
from documentor.workspace import Workspace
from documentor.formats import DocumentError


def meta(text):
    raw=text.encode("utf-8")
    return {"etag":'"abc"', "file_id":"file-id", "sha256":hashlib.sha256(raw).hexdigest(),
            "size":len(raw),"characters":len(text)}


def page(text,offset):
    end=min(offset+cloud.PAGE,len(text))
    return {**meta(text),"text":text[offset:end],"offset":offset,"next_offset":end if end<len(text) else None}


class V04(unittest.TestCase):
    def test_paged_full_read_unicode(self):
        text="Café 中文 🙂\n"*5000
        def simulate(helper,path,name,args,**kwargs):
            if name=="opencloud_read":
                raise DocumentError("full read unavailable")
            if name=="opencloud_stat":
                return meta(text)
            self.assertEqual(args["etag"],'"abc"')
            self.assertEqual(args["file_id"],"file-id")
            return page(text,int(args["offset"]))
        with patch.object(cloud,"call",side_effect=simulate):
            result=cloud.read("/helper","a.md")
        self.assertEqual(result["text"],text)
        self.assertEqual(result["revision"],meta(text)["sha256"])

    def test_page_conflict_and_bad_boundary(self):
        text="a"*5000
        good=meta(text)
        for broken in (dict(page(text,0),sha256="b"*64),dict(page(text,0),next_offset=0),
                       dict(page(text,0),text="short"),dict(page(text,0),file_id="other")):
            with patch.object(cloud,"call",side_effect=[good,broken]):
                with self.assertRaises(DocumentError):
                    cloud.read_page("/helper","a.md")
        with patch.object(cloud,"call",return_value=good) as call:
            with self.assertRaises(DocumentError):
                cloud.read_page("/helper","a.md",4096,"wrong")
            self.assertEqual(call.call_count,1)

    def test_page_wrong_digest_reassembled(self):
        text="a"*5000
        good=meta(text)
        first=dict(page(text,0),text="b"*4096)
        with patch.object(cloud,"call",side_effect=[DocumentError("bounded"),good,first,page(text,4096)]):
            with self.assertRaises(DocumentError):
                cloud.read("/helper","a.md")

    def test_metadata_bounds(self):
        for change in ({"size":cloud.MAX_CLOUD+1},{"size":True},{"characters":-1},{"sha256":"bad"}):
            with patch.object(cloud,"call",return_value={**meta("abc"),**change}):
                with self.assertRaises(DocumentError):
                    cloud.stat_document("/helper","a.md")

    def test_patch_size_rejected_before_access(self):
        with patch.object(cloud,"call") as call:
            with self.assertRaises(DocumentError):
                cloud.replace("/helper","a.md","rev",'"a"',"id","old","x"*(cloud.MAX_PATCH+1),True)
            call.assert_not_called()

    def test_cloud_tools_exact_allowlists(self):
        self.assertEqual(len(cloud_tools(False)),2)
        self.assertEqual(len(cloud_tools(True)),3)
        allowed={"a.md","b.md"}
        writes={"b.md"}
        args={"path":"a.md","expected":"rev","etag":'"a"',"file_id":"id","old":"old","new":"new"}
        with patch.object(cloud,"read_page") as read,patch.object(cloud,"replace") as replace:
            for name,data in (("cloud_document_read",{"path":"secret.md"}),
                             ("cloud_document_replace",args),
                             ("cloud_document_read",{"path":"a.md","offset":True}),
                             ("cloud_document_read",{"path":"a.md","helper":"/evil"})):
                with self.assertRaises(DocumentError):
                    cloud_dispatch("/helper",allowed,writes,name,data)
            read.assert_not_called()
            replace.assert_not_called()
            cloud_dispatch("/helper",allowed,writes,"cloud_document_preview",args)
            self.assertFalse(replace.call_args.kwargs["apply"])
            cloud_dispatch("/helper",allowed,writes,"cloud_document_replace",dict(args,path="b.md"))
            self.assertTrue(replace.call_args.kwargs["apply"])
            with self.assertRaises(DocumentError):
                cloud_dispatch("/helper",allowed,set(),"cloud_document_replace",dict(args,path="b.md"))

    def test_rtf_escaping_unicode_and_table(self):
        text="# Title\n**Bold** *Italic*\nCafé 🙂 {x} \\object\n| A | B |\n| --- | --- |\n| 1 | 2 |\n"
        rtf=formats.render(".rtf",text).decode("ascii")
        self.assertTrue(rtf.startswith(r"{\rtf1"))
        self.assertIn(r"{\b Bold}",rtf)
        self.assertIn(r"{\i Italic}",rtf)
        self.assertIn(r"\u233?",rtf)
        self.assertIn(r"\u-10179?\u-8638?",rtf)
        self.assertIn(r"\{x\}",rtf)
        self.assertIn(r"\\object",rtf)
        self.assertIn(r"\trowd",rtf)
        self.assertIn(r"\cellx4680",rtf)
        with self.assertRaises(DocumentError):
            formats.read(".rtf",rtf.encode())

    def test_rtf_export_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws=Workspace(tmp)
            try:
                rev=ws.create("a.md","**Text**")["revision"]
                ws.export("a.md","a.rtf",rev)
                original=(Path(tmp)/"a.rtf").read_bytes()
                with self.assertRaises(FileExistsError):
                    ws.export("a.md","a.rtf",rev)
                self.assertEqual((Path(tmp)/"a.rtf").read_bytes(),original)
            finally:
                ws.close()


if __name__=="__main__":
    unittest.main()
