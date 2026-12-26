import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from documentor import cloud, formats
from documentor.cli import cloud_dispatch, cloud_tools
from documentor.formats import DocumentError
from documentor.workspace import Workspace


def metadata(text):
    raw=text.encode()
    return dict(sha256=hashlib.sha256(raw).hexdigest(),etag='"abc"',file_id="id",size=len(raw))


class V05(unittest.TestCase):
    def test_listing_projection_and_scope(self):
        rows=[{"name":"a.md","type":"file"},{"name":"b.docx","type":"file"},{"name":"Folder","type":"folder"},{"name":"c.txt","type":"file"}]
        with patch.object(cloud,"call",return_value=dict(entries=rows,depth=1,count=4)) as call:
            data=cloud_dispatch("/helper",set(),set(),"cloud_document_list",{"directory":"Documents"},{"Documents"},set())
            self.assertEqual([r["name"] for r in data["entries"]],["Folder","a.md","c.txt"])
            self.assertFalse(data["grants_access"])
            self.assertEqual(data["source_count"],4)
            self.assertEqual(data["excluded_file_count"],1)
            self.assertEqual(data["count"],3)
            self.assertEqual(data["listing_scope"],"document_projection")
            self.assertIs(data["inventory_complete"],False)
            self.assertTrue(call.call_args.kwargs["directory"])
            with self.assertRaises(DocumentError):
                cloud_dispatch("/helper",set(),set(),"cloud_document_read",{"path":"Documents/a.md"},{"Documents"},set())
            with self.assertRaises(DocumentError):
                cloud_dispatch("/helper",set(),set(),"cloud_document_list",{"directory":"Private"},{"Documents"},set())
            self.assertEqual(call.call_count,1)

    def test_directory_invalid_paths_and_entries(self):
        for path in ("/x","../x","x//y","x\\y","x/.hidden","x\nz"):
            with self.assertRaises(DocumentError):
                cloud.directory_check(path)
        for rows in ([{"name":"../a","type":"file"}],[{"name":"a","type":"bad"}],
                     [{"name":"a.md","type":"file"}]*2,[{"name":".","type":"folder"}]):
            with patch.object(cloud,"call",return_value=dict(entries=rows,depth=1,count=len(rows))):
                with self.assertRaises(DocumentError):
                    cloud.list_directory("/helper",".")

    def test_binary_only_and_empty_directory_are_distinct(self):
        rows=[{"name":"build%d.apk"%n,"type":"file"} for n in (3,4,5)]
        for source in (rows,[]):
            with self.subTest(count=len(source)):
                with patch.object(cloud,"call",return_value=dict(entries=source,depth=1,count=len(source))):
                    data=cloud.list_directory("/helper","Artifacts/Android/fixture")
                    self.assertEqual(data["entries"],[])
                    self.assertEqual(data["count"],0)
                    self.assertEqual(data["source_count"],len(source))
                    self.assertEqual(data["excluded_file_count"],len(source))
                    self.assertEqual(data["listing_scope"],"document_projection")
                    self.assertIs(data["inventory_complete"],False)
                    self.assertIs(data["grants_access"],False)

    def test_document_only_listing_is_not_retention_inventory(self):
        rows=[{"name":"readme.MD","type":"file"},{"name":"Folder","type":"folder"}]
        with patch.object(cloud,"call",return_value=dict(entries=rows,depth=1,count=2)):
            data=cloud.list_directory("/helper",".")
            self.assertEqual(data["count"],2)
            self.assertEqual(data["source_count"],2)
            self.assertEqual(data["excluded_file_count"],0)
            self.assertIs(data["inventory_complete"],False)

    def test_directory_response_counts_and_depth_must_be_exact_integers(self):
        row={"name":"a.md","type":"file"}
        for count,depth in ((True,1),(1,True),(1.0,1),(1,1.0),(0,1),(2,1),(1,2),(None,1)):
            with self.subTest(count=count,depth=depth):
                with patch.object(cloud,"call",return_value=dict(entries=[row],depth=depth,count=count)):
                    with self.assertRaises(DocumentError):
                        cloud.list_directory("/helper",".")

    def test_create_risk_and_path_scope(self):
        args={"path":"a.md","text":"Hello","accept_nonatomic":True}
        self.assertEqual({t["name"] for t in cloud_tools(False)},
                         {"cloud_document_read", "cloud_document_preview"})
        self.assertEqual({t["name"] for t in cloud_tools(True,True,True)},
                         {"cloud_document_read", "cloud_document_preview", "cloud_document_replace",
                          "cloud_document_list", "cloud_document_create", "cloud_project_dossier"})
        with patch.object(cloud,"call") as call:
            for opts in (({"a.md"},set(),False),({"b.md"},{"b.md"},True)):
                allowed,creates,accept=opts
                with self.assertRaises(DocumentError):
                    cloud_dispatch("/helper",allowed,set(),"cloud_document_create",dict(args,accept_nonatomic=accept),set(),creates)
            with self.assertRaises(DocumentError):
                cloud.create_document("/helper","a.md","Hello",False)
            with self.assertRaises(DocumentError):
                cloud.create_document("/helper","a.md","x"*(cloud.MAX_PATCH+1),True)
            call.assert_not_called()

    def test_create_readback_and_uncertain_no_retry(self):
        text="Hello 🙂\n"
        meta=metadata(text)
        reply={**meta,"status":"verified_created","atomic":False}
        with patch.object(cloud,"call",side_effect=[reply,{**meta,"text":text}]) as call:
            result=cloud_dispatch("/helper",{"a.md"},set(),"cloud_document_create",
                    {"path":"a.md","text":text,"accept_nonatomic":True},set(),{"a.md"})
            self.assertTrue(result["verified"])
            self.assertFalse(result["atomic"])
            self.assertTrue(call.call_args_list[0].kwargs["create"])
            self.assertEqual(call.call_count,2)
        for reply2 in (dict(reply,atomic=True),dict(reply,status="uncertain")):
            with patch.object(cloud,"call",return_value=reply2) as call:
                with self.assertRaises(DocumentError):
                    cloud.create_document("/helper","a.md",text,True)
                self.assertEqual(call.call_count,1)
        with patch.object(cloud,"call",side_effect=[reply,{**meta,"file_id":"different","text":text}]) as call:
            with self.assertRaises(DocumentError):
                cloud.create_document("/helper","a.md",text,True)
            self.assertEqual(call.call_count,2)

    def test_epub_package_and_links(self):
        text="# My & title\n## **Bold** section\nCafé 🙂 <script>\n- One\n- Two\n| A | B |\n| --- | --- |\n| 1 | 2 |\n"
        raw=formats.render(".epub",text)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertEqual(z.infolist()[0].filename,"mimetype")
            self.assertEqual(z.infolist()[0].compress_type,zipfile.ZIP_STORED)
            self.assertEqual(z.read("mimetype"),b"application/epub+zip")
            for name in ("META-INF/container.xml","EPUB/package.opf","EPUB/document.xhtml","EPUB/nav.xhtml"):
                formats.xml(z.read(name))
            doc=z.read("EPUB/document.xhtml").decode()
            nav=z.read("EPUB/nav.xhtml").decode()
            self.assertIn('id="section-1"',doc)
            self.assertIn('document.xhtml#section-1',nav)
            self.assertIn('document.xhtml#section-2',nav)
            self.assertIn("&lt;script&gt;",doc)
            self.assertNotIn("<script>",doc)
            self.assertIn("Café 🙂",doc)
            self.assertIn("<table>",doc)
            self.assertIn("<strong>Bold</strong>",doc)
        with self.assertRaises(DocumentError):
            formats.read(".epub",raw)

    def test_epub_empty_navigation_fallback_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            ws=Workspace(root)
            try:
                rev=ws.create("a.md","Plain text")["revision"]
                ws.export("a.md","book.epub",rev)
                raw=(Path(root)/"book.epub").read_bytes()
                with zipfile.ZipFile(io.BytesIO(raw)) as z:
                    self.assertIn(b"document.xhtml#document",z.read("EPUB/nav.xhtml"))
                with self.assertRaises(FileExistsError):
                    ws.export("a.md","book.epub",rev)
                self.assertEqual((Path(root)/"book.epub").read_bytes(),raw)
            finally:
                ws.close()

    def test_structured_mcp_results_and_legacy(self):
        with tempfile.TemporaryDirectory() as root:
            for version in ("2025-11-25","2025-06-18","2024-11-05"):
                def req(i,m,p):
                    return dict(jsonrpc="2.0",id=i,method=m,params=p)
                msgs=[req(1,"initialize",dict(protocolVersion=version,capabilities={},clientInfo={"name":"fixture","version":"1"})),
                      {"jsonrpc":"2.0","method":"notifications/initialized"},req(2,"tools/list",{}),
                      req(3,"tools/call",{"name":"document_formats","arguments":{}}),
                      req(4,"tools/call",{"name":"unavailable","arguments":{}})]
                proc=subprocess.run([sys.executable,"-m","documentor","--root",root,"mcp","--allow-path","fixture.md"],input="\n".join(map(json.dumps,msgs))+"\n",text=True,capture_output=True,check=True)
                rows={r["id"]:r["result"] for r in map(json.loads,proc.stdout.splitlines())}
                self.assertEqual(rows[1]["protocolVersion"],version)
                modern=version!="2024-11-05"
                self.assertEqual("outputSchema" in rows[2]["tools"][0],modern)
                self.assertEqual("structuredContent" in rows[3],modern)
                if modern:
                    self.assertEqual(rows[3]["structuredContent"],json.loads(rows[3]["content"][0]["text"]))
                self.assertTrue(rows[4]["isError"])
                self.assertNotIn("structuredContent",rows[4])


if __name__=="__main__":
    unittest.main()
