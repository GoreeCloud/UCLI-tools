"""Read-only structural review of the actual static Markdown renderer.

Findings are bounded counts, not source text or accessibility certification.
"""
from pathlib import PurePosixPath
from . import formats, htmlrender

def review(ws,path,expected,language=None):
    if PurePosixPath(path).suffix.lower()!=".md":
        raise formats.DocumentError("accessibility review requires a Markdown source")
    doc=ws.read(path)
    if doc["revision"]!=expected or not doc["editable"]:
        raise formats.DocumentError("source revision conflict or nonauthoritative source")
    lang="en" if language is None else htmlrender.language_check(language)
    html=htmlrender.render(formats.validate_text(doc["text"]),lang).decode("utf-8")
    body=html.split("<main>",1)[1].rsplit("</main>",1)[0]
    tree=formats.xml(("<main>"+body+"</main>").encode("utf-8"))
    headings=[n for n in tree.iter() if n.tag in ("h1","h2","h3","h4","h5","h6")]
    label=lambda n: "".join(n.itertext()).strip()
    levels=[int(n.tag[1]) for n in headings]
    headers=list(tree.iter("th"))
    tables=list(tree.iter("table"))
    counts={
        "language_not_explicit":int(language is None),
        "missing_heading":int(not headings),
        "missing_nonempty_h1":int(not any(n.tag=="h1" and label(n) for n in headings)),
        "first_heading_not_h1":int(bool(levels) and levels[0]!=1),
        "heading_level_jump":sum(b>a+1 for a,b in zip(levels,levels[1:])),
        "empty_heading":sum(not label(n) for n in headings),
        "empty_column_header":sum(not label(n) for n in headers),
        "header_only_table":sum(not t.findall("tbody/tr") for t in tables),
    }
    return {"revision":doc["revision"],"language":lang,"headings":len(headings),
            "tables":len(tables),"findings":{k:v for k,v in counts.items() if v},
            "review":"static_structure_only","certified":False}
