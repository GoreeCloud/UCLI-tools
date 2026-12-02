"""Self-contained, reflowable EPUB 3 export; no external resources or scripting."""
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
import re
from . import formats as f
from .htmlrender import render as render_html, STYLE, title_from_body, plain_heading, language_check

XHTML="http://www.w3.org/1999/xhtml"
EPUB="http://www.idpf.org/2007/ops"


def render(text,language="en"):
    language=language_check(language)
    f.validate_text(text)
    # Reuse the escaped static HTML body; parse to ensure well-formed XHTML.
    html=render_html(text,language).decode("utf-8")
    body=html.split("<main>",1)[1].rsplit("</main>",1)[0]
    title=escape(title_from_body(body))
    nav=[]
    def identify(m):
        ident="section-"+str(len(nav)+1)
        nav.append((ident,escape(plain_heading(m[2]) or "Section "+str(len(nav)+1))))
        return f'<h{m[1]} id="{ident}">{m[2]}</h{m[1]}>'
    body=re.sub(r"<h([1-6])>(.*?)</h\1>",identify,body)
    if not nav:
        nav=[("document",title)]
    links="".join(f'<li><a href="document.xhtml#{ident}">{label}</a></li>' for ident,label in nav)
    # Labels may contain inline spans/code; never contain user-provided tags.
    def xhtml(content,name):
        return f'<?xml version="1.0" encoding="UTF-8"?><html xmlns="{XHTML}" xmlns:epub="{EPUB}" xml:lang="{language}" lang="{language}"><head><title>{name}</title><link rel="stylesheet" type="text/css" href="style.css"/></head><body>{content}</body></html>'
    doc=xhtml('<main id="document">'+body+"</main>",title)
    navigation=xhtml('<nav epub:type="toc" id="toc"><h1 lang="en" xml:lang="en">Contents</h1><ol>'+links+"</ol></nav>","Contents")
    f.xml(doc.encode())
    f.xml(navigation.encode())
    ident="urn:sha256:"+sha256(text.encode()).hexdigest()
    modified=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    opf=f'''<?xml version="1.0" encoding="UTF-8"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="book-id"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="book-id">{ident}</dc:identifier><dc:title>{title}</dc:title><dc:language>{language}</dc:language><meta property="dcterms:modified">{modified}</meta></metadata><manifest><item id="document" href="document.xhtml" media-type="application/xhtml+xml"/><item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/><item id="css" href="style.css" media-type="text/css"/></manifest><spine><itemref idref="document"/></spine></package>'''
    container='<?xml version="1.0" encoding="UTF-8"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container" version="1.0"><rootfiles><rootfile full-path="EPUB/package.opf" media-type="application/oebps-package+xml"/></rootfiles></container>'
    return f.package({"mimetype":"application/epub+zip","META-INF/container.xml":container,
        "EPUB/package.opf":opf,"EPUB/document.xhtml":doc,"EPUB/nav.xhtml":navigation,
        "EPUB/style.css":STYLE},first_stored=True)
