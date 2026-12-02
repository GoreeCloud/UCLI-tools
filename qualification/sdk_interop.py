"""Independent MCP SDK 2.3.0 qualification, synthetic documents only."""
import asyncio
import json
import sys
import tempfile
import secrets
import threading
from importlib.metadata import version
from pathlib import Path
import httpx2
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from documentor.workspace import Workspace
from documentor.http_preview import server

async def verify(client, expected, writable=False):
    assert client.protocol_version == expected, client.protocol_version
    tools = {t.name for t in (await client.list_tools()).tools}
    assert "document_read" in tools
    assert ("document_create" in tools) == writable
    read = await client.call_tool("document_read", {"path":"sample.md"})
    assert not read.is_error and read.structured_content["text"] == "# Sample\nCafé 🙂\n"
    denied = await client.call_tool("document_read", {"path":"private.md"})
    assert denied.is_error
    if writable:
        created=await client.call_tool("document_create",{"path":"new.md","text":"Created by official SDK"})
        assert not created.is_error
        new=await client.call_tool("document_read",{"path":"new.md"})
        assert new.structured_content["text"]=="Created by official SDK"
        blocked=await client.call_tool("document_replace",{"path":"sample.md","expected":read.structured_content["revision"],"old":"Sample","new":"Modified"})
        assert blocked.is_error
        print("PASS exact write subset and create/readback",flush=True)
    print("PASS", expected, "list/read/scope", flush=True)

async def main():
    assert version("mcp") == "2.3.0"
    with tempfile.TemporaryDirectory() as root:
        ws=Workspace(root)
        try:
            ws.create("sample.md","# Sample\nCafé 🙂\n")
            ws.create("private.md","Synthetic private test")
            for mode, expected in (("auto","2026-07-28"),("legacy","2025-11-25")):
                params=StdioServerParameters(command=sys.executable,args=["-m","documentor","--root",root,"mcp","--allow-path","sample.md"],cwd=str(Path.cwd()))
                async with Client(params,mode=mode) as client:
                    await verify(client,expected)
            params=StdioServerParameters(command=sys.executable,args=["-m","documentor","--root",root,"mcp","--allow-path","sample.md","--allow-path","new.md","--allow-write","--allow-write-path","new.md"],cwd=str(Path.cwd()))
            async with Client(params) as client:
                await verify(client,"2026-07-28",writable=True)
            ws.create("template.txt","# {{title}}")
            args=["-m","documentor","--root",root,"mcp","--workflow-tools","--allow-write"]
            for path in ("sample.md","template.txt","created.md","output.html"):
                args.extend(["--allow-path",path])
            for path in ("created.md","output.html"):
                args.extend(["--allow-write-path",path])
            async with Client(StdioServerParameters(command=sys.executable,args=args,cwd=str(Path.cwd()))) as client:
                names={t.name for t in (await client.list_tools()).tools}
                assert {"document_search","document_custom_template","document_batch_export"}<=names
                result=await client.call_tool("document_search",{"paths":["sample.md"],"query":"Sample"})
                assert not result.is_error and len(result.structured_content["matches"])==1
                denied=await client.call_tool("document_search",{"paths":["private.md"],"query":"Synthetic"})
                assert denied.is_error
                result=await client.call_tool("document_custom_template",{"source":"template.txt","path":"created.md","expected":ws.read("template.txt")["revision"],"values":{"title":"Created"}})
                assert not result.is_error and ws.read("created.md")["text"]=="# Created"
                jobs=[{"source":"created.md","target":"output.html","expected":ws.read("created.md")["revision"]}]
                preview=await client.call_tool("document_batch_export",{"jobs":jobs})
                assert not preview.is_error and preview.structured_content["dry_run"]
                assert not (Path(root)/"output.html").exists()
                applied=await client.call_tool("document_batch_export",{"jobs":jobs,"apply":True})
                assert not applied.is_error and applied.structured_content["complete"]
                print("PASS official SDK opt-in search, custom template, batch preview/apply and scope denial",flush=True)
            source=json.dumps({"sheets":[{"name":"Budget","rows":[["Item"],["Food"]]}]})
            params=StdioServerParameters(command=sys.executable,args=["-m","documentor","--root",root,"mcp","--allow-path","managed.xlsx","--allow-write","--allow-write-path","managed.xlsx"],cwd=str(Path.cwd()))
            async with Client(params) as client:
                result=await client.call_tool("document_create",{"path":"managed.xlsx","text":source,"managed":True})
                assert not result.is_error
                rev=result.structured_content["revision"]
                result=await client.call_tool("document_read",{"path":"managed.xlsx"})
                assert not result.is_error and result.structured_content["text"]==source
                result=await client.call_tool("document_replace",{"path":"managed.xlsx","expected":rev,"old":"Food","new":"Travel"})
                assert not result.is_error and ws.read("managed.xlsx")["text"]==source.replace("Food","Travel")
                print("PASS official SDK managed workbook create/read/edit",flush=True)
            token=secrets.token_urlsafe(32)
            http=server(ws,{"sample.md"},token)
            thread=threading.Thread(target=http.serve_forever,daemon=True)
            thread.start()
            try:
                async with httpx2.AsyncClient(headers={"Authorization":"Bearer "+token},timeout=10,trust_env=False) as hc:
                    transport=streamable_http_client("http://127.0.0.1:"+str(http.server_port)+"/mcp",http_client=hc)
                    async with Client(transport) as client:
                        await verify(client,"2026-07-28")
                        print("PASS official SDK modern authenticated loopback HTTP",flush=True)
                    transport=streamable_http_client("http://127.0.0.1:"+str(http.server_port)+"/mcp",http_client=hc)
                    async with Client(transport,mode="legacy") as client:
                        await verify(client,"2025-11-25")
                        print("PASS official SDK legacy authenticated loopback HTTP",flush=True)
            finally:
                http.shutdown(); http.server_close(); thread.join(timeout=2)
        finally:
            ws.close()

if __name__=="__main__":
    asyncio.run(main())
