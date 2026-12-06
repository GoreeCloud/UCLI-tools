"""Managed JSON-source workbooks and presentations (version 1).

No imported Office processing: all untrusted members must match a fresh
local render, including the exact source part and relationships.
"""
import base64
import binascii
from . import formats as f

TYPES={".xlsx":"xl/_rels/workbook.xml.rels",".pptx":"ppt/_rels/presentation.xml.rels"}
PART="customXml/documentor-source.xml"
NS="urn:goreecloud:documentor:managed-structured:1"
REL="http://schemas.openxmlformats.org/package/2006/relationships"
CT="http://schemas.openxmlformats.org/package/2006/content-types"
CUSTOM="http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml"

def render(ext,text,*,legacy_prefix=False):
    if ext not in TYPES:
        raise f.DocumentError("managed structured export requires XLSX or PPTX")
    text=f.validate_text(text)
    from .structured_office import workbook,deck
    entries=f.archive(workbook(text,profile=False) if ext==".xlsx" else deck(text,profile=False))
    if PART in entries:
        raise f.DocumentError("managed source part collision")
    encoded=base64.b64encode(text.encode("utf-8")).decode("ascii")
    entries[PART]=f'<source xmlns="{NS}" format="{ext}" encoding="base64">{encoded}</source>'.encode("ascii")
    relname=TYPES[ext]
    root=f.xml(entries[relname])
    if root.tag!=f"{{{REL}}}Relationships" or any(n.get("Id")=="rIdDocumentorSource" for n in root):
        raise f.DocumentError("invalid managed source relationship")
    import xml.etree.ElementTree as ET
    if legacy_prefix:
        ET.SubElement(root,f"{{{REL}}}Relationship",{"Id":"rIdDocumentorSource","Type":CUSTOM,"Target":"../"+PART})
        entries[relname]=ET.tostring(root,encoding="utf-8")
    else:
        # LibreOffice's OOXML loader may reject prefixed OPC metadata.
        # The original generated part uses the default namespace.
        end=b"</Relationships>"
        if entries[relname].count(end)!=1:
            raise f.DocumentError("unexpected generated relationship syntax")
        addition=f'<Relationship Id="rIdDocumentorSource" Type="{CUSTOM}" Target="../{PART}"/>'.encode("ascii")
        entries[relname]=entries[relname].replace(end,addition+end)
    root=f.xml(entries["[Content_Types].xml"])
    if root.tag!=f"{{{CT}}}Types":
        raise f.DocumentError("invalid content type map")
    if legacy_prefix:
        ET.SubElement(root,f"{{{CT}}}Override",{"PartName":"/"+PART,"ContentType":"application/xml"})
        entries["[Content_Types].xml"]=ET.tostring(root,encoding="utf-8")
    else:
        end=b"</Types>"
        original=entries["[Content_Types].xml"]
        if original.count(end)!=1:
            raise f.DocumentError("unexpected generated content type syntax")
        addition=f'<Override PartName="/{PART}" ContentType="application/xml"/>'.encode("ascii")
        entries["[Content_Types].xml"]=original.replace(end,addition+end)
    data=f.package(entries)
    # Enforce both compressed and expanded limits before returning.
    f.archive(data)
    return data

def read(ext,raw):
    members=f.archive(raw)
    if PART not in members:
        raise f.DocumentError("unmanaged structured Office files are export-only")
    try:
        node=f.xml(members[PART])
        if node.tag!=f"{{{NS}}}source" or node.attrib!={"format":ext,"encoding":"base64"} or len(node):
            raise f.DocumentError("invalid source part")
        encoded=node.text or ""
        if len(encoded)>4*((f.MAX_TEXT+2)//3):
            raise f.DocumentError("source part exceeds limit")
        text=f.validate_text(base64.b64decode(encoded,validate=True).decode("utf-8"))
        if members!=f.archive(render(ext,text)):
            # v0.15/v0.16 used ElementTree's namespace prefix serialization.
            # Recognize only that exact legacy canonical render, not arbitrary
            # normalization or external modifications.
            if members!=f.archive(render(ext,text,legacy_prefix=True)):
                raise f.DocumentError("package members do not match")
        return text,True
    except (ValueError,UnicodeError,binascii.Error,KeyError,ArithmeticError,RecursionError):
        raise f.DocumentError("managed structured Office verification failed; preserve the original file") from None
