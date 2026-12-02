"""Independent headless LibreOffice/Poppler qualification of synthetic files.

Only locally generated fixture packages are opened. No real user documents,
external assets, interactive desktop, or production profile is used.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from documentor import formats, office_managed, structured_managed, office_rich

TEXT="# Family plan\n\n**Review** and *confirm*.\n\n| Item | Value |\n| --- | --- |\n| Food | Twelve |\n"
BOOK=json.dumps({"sheets":[{"name":"Budget","rows":[["Item","Amount"],["Food",12],["Savings",8],["Total",{"calculation":{"op":"sum","refs":["B2","B3"]}}]]}]})
DECK=json.dumps({"slides":[{"title":"Family plan","body":["Review","Confirm"]},{"title":"Next steps","body":["Food","Savings"]}]})

# Boundary-case synthetic presentation: long title and six distinct body
# lines. This verifies text visibility and bounds, not general visual quality.
STRESS_DECK={"slides":[{"title":"Family planning and recovery checklist for the coming year and important shared records","body":[f"Step {i}: Review family records and confirm the next action" for i in range(1,7)]},{"title":"Closing summary","body":[]}]}

def check_slide_bounds(pdf,expected,env,root):
    bbox=run("pdftotext","-bbox-layout","-enc","UTF-8",str(pdf),"-",env=env,cwd=root)
    tree=ET.fromstring(bbox)
    ns={"h":"http://www.w3.org/1999/xhtml"}
    pages=tree.findall(".//h:page",ns)
    assert len(pages)==len(expected)
    for page,spec in zip(pages,expected):
        width=float(page.get("width"));height=float(page.get("height"))
        assert width>0 and height>0
        words=page.findall(".//h:word",ns)
        actual=" ".join("".join(w.itertext()) for w in words)
        for phrase in [spec["title"]]+spec["body"]:
            assert phrase in actual, "slide text missing or clipped"
        for w in words:
            x0,y0,x1,y1=(float(w.get(k)) for k in ("xMin","yMin","xMax","yMax"))
            assert 12<=x0<x1<=width-12 and 12<=y0<y1<=height-12,"slide text outside safe page margin"
    print("PASS boundary-case slide text completeness and 12pt page margins",flush=True)

def run(*args,env,cwd):
    r=subprocess.run(args,env=env,cwd=cwd,capture_output=True,text=True,timeout=75,check=True)
    return r.stdout

def main():
    office=shutil.which("libreoffice")
    if not office:
        raise RuntimeError("LibreOffice Writer, Calc and Impress required")
    with tempfile.TemporaryDirectory(prefix="documentor-render-qa-") as d:
        root=Path(d)
        env={**os.environ,"HOME":str(root),"SAL_USE_VCLPLUGIN":"svp","LC_ALL":"C.UTF-8"}
        fixtures=[]
        for ext in (".docx",".odt"):
            fixtures.extend([(ext,TEXT,office_rich.render,("Family plan","Review","confirm","Food","Twelve")),
                             (ext,TEXT,office_managed.render,("Family plan","Review","confirm","Food","Twelve"))])
        for ext,source,words in ((".xlsx",BOOK,("Item","Food","Savings","Total","20")),(".pptx",DECK,("Family plan","Review","Confirm","Next steps","Savings"))):
            fixtures.extend([(ext,source,formats.render,words),(ext,source,structured_managed.render,words)])
        fixtures.append((".pptx",json.dumps(STRESS_DECK),formats.render,("Family planning","Step 1:","Step 6:","Closing summary")))
        print(run(office,"--version",env=env,cwd=root).strip(),flush=True)
        for i,(ext,source,renderer,words) in enumerate(fixtures):
            original=renderer(ext,source)
            path=root/(f"fixture-{i}"+ext);path.write_bytes(original)
            profile=root/f"profile-{i}"
            user=profile/"user";user.mkdir(parents=True)
            (user/"registrymodifications.xcu").write_text('<?xml version="1.0" encoding="UTF-8"?><oor:items xmlns:oor="http://openoffice.org/2001/registry"><item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>3</value></prop></item></oor:items>')
            output=root/f"output-{i}";output.mkdir()
            conversion=run(office,"-env:UserInstallation="+profile.as_uri(),"--headless","--nologo","--nodefault","--norestore","--convert-to","pdf","--outdir",str(output),str(path),env=env,cwd=root)
            pdf=output/(path.stem+".pdf")
            assert pdf.is_file() and pdf.read_bytes().startswith(b"%PDF-"),f"render missing for {ext}: {conversion[:300]}"
            text=run("pdftotext","-enc","UTF-8",str(pdf),"-",env=env,cwd=root)
            assert all(word in text for word in words),f"missing expected text in {ext} fixture {i}"
            info=run("pdfinfo",str(pdf),env=env,cwd=root)
            pages=int(next(line.split(":")[1] for line in info.splitlines() if line.startswith("Pages:")))
            assert 1<=pages<=8
            if ext==".pptx":
                assert pages==2
                if source==json.dumps(STRESS_DECK):
                    check_slide_bounds(pdf,STRESS_DECK["slides"],env,root)
            assert hashlib.sha256(path.read_bytes()).digest()==hashlib.sha256(original).digest()
            print(f"PASS independent LibreOffice rendering {ext} fixture {i}: {pages} page(s), text and original preserved",flush=True)

if __name__=="__main__": main()
