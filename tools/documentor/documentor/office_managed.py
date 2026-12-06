"""Version-1 managed Office packages.

The embedded Markdown is authoritative only when every package member exactly
matches a fresh render. Externally edited packages fail closed. This is not a
general-purpose Office editing engine or a signature/authenticity mechanism.
"""
import base64
import binascii
from . import formats as f
from . import office_rich

NS = "urn:goreecloud:documentor:managed-office:1"
PARTS = {".docx":"customXml/item1.xml", ".odt":"Documentor/source.xml"}


def render(ext,text):
    text=f.validate_text(text)
    if ext not in PARTS:
        raise f.DocumentError("managed Office supports DOCX and ODT only")
    entries={k:v.decode("utf-8") for k,v in f.archive(office_rich.render(ext,text,profile=False)).items()}
    # Base64 retains exact UTF-8 whitespace and Markdown syntax.
    source=base64.b64encode(text.encode("utf-8")).decode("ascii")
    entries[PARTS[ext]]=f'<source xmlns="{NS}" encoding="base64">{source}</source>'
    if ext==".docx":
        rel="word/_rels/document.xml.rels"
        entries[rel]=entries[rel].replace("</Relationships>",'<Relationship Id="rIdDocumentorSource" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml" Target="../customXml/item1.xml"/></Relationships>')
    else:
        manifest="META-INF/manifest.xml"
        entries[manifest]=entries[manifest].replace("</manifest:manifest>",'<manifest:file-entry manifest:full-path="Documentor/source.xml" manifest:media-type="text/xml"/></manifest:manifest>')
    return f.package(entries,first_stored=ext==".odt")


def source(ext,members):
    """Return exact source only for a canonical, entirely verified package."""
    part=PARTS.get(ext)
    if part not in members:
        return None
    try:
        root=f.xml(members[part])
        if root.tag!=f"{{{NS}}}source" or root.attrib!={"encoding":"base64"} or len(root):
            return None
        encoded=root.text or ""
        if len(encoded)>4*((f.MAX_TEXT+2)//3):
            return None
        text=f.validate_text(base64.b64decode(encoded,validate=True).decode("utf-8"))
        if members==f.archive(render(ext,text)):
            return text
    except (f.DocumentError,UnicodeError,ValueError,binascii.Error,RecursionError,OverflowError):
        pass
    return None
