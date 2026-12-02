"""Independent MCP SDK 2.3.0 qualification, synthetic documents only."""
import asyncio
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
