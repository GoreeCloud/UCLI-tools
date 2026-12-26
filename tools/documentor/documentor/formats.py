"""Bounded document formats; never fetch links, run macros or execute document content."""
import io
import re
import zipfile
import xml.etree.ElementTree as ET
from html import escape
from pathlib import PurePosixPath

MAX_TEXT = 512 * 1024
# Existing Markdown/text files only: matches the paged OpenCloud helper bound.
# New documents, fragments and every renderer keep MAX_TEXT.
MAX_PLAIN = 1024 * 1024
PLAIN = {".md", ".txt"}
MAX_FILE = 8 * 1024 * 1024
EDITABLE = {".md", ".txt", ".docx", ".odt"}
MANAGED_ONLY = {".xlsx", ".pptx"}
EXPORTS = EDITABLE | {".html", ".pdf", ".rtf", ".epub", ".xlsx", ".pptx"}
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
O = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
T = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
S = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
M = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"


class DocumentError(ValueError):
    pass


def validate_text(text):
    if not isinstance(text, str):
        raise DocumentError("text must be a string")
    if len(text.encode("utf-8")) > MAX_TEXT:
        raise DocumentError("document text exceeds limit")
    if any(ord(c) < 32 and c not in "\n\t" for c in text) or any(ord(c) in (0xfffe, 0xffff) for c in text):
        raise DocumentError("unsupported control character; use LF line endings")
    return text


PLAIN_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\ufffe\uffff]")


def validate_plain(text, *, limit=MAX_PLAIN, allow_split_crlf=False):
    """Validate existing Markdown/text without normalizing its line endings.

    Only complete CRLF pairs are accepted in addition to LF. allow_split_crlf
    is for a nonfinal page whose last character is the CR of a CRLF pair.
    """
    if not isinstance(text, str):
        raise DocumentError("text must be a string")
    if len(text.encode("utf-8")) > limit:
        raise DocumentError("document text exceeds limit")
    checked = text[:-1] if allow_split_crlf and text.endswith("\r") else text
    if PLAIN_CONTROL.search(checked.replace("\r\n", "\n")):
        raise DocumentError("unsupported control character; use LF or complete CRLF line endings")
    return text


def line_endings(text):
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    return "mixed" if crlf and lf else "crlf" if crlf else "lf" if lf else "none"


def replace_once(text, old, new, label="old text"):
    """Exact single replacement; never retries with different line endings."""
    if text.count(old) != 1:
        if "\n" in old and "\r" not in old and text.count(old.replace("\n", "\r\n")) == 1:
            raise DocumentError(label + " must occur exactly once; this document uses CRLF, so write \\r\\n in old and new")
        raise DocumentError(label + " must occur exactly once")
    return text.replace(old, new, 1)


def heading(line):
    m = re.fullmatch(r"(#{1,6}) (.*)", line)
    return (len(m[1]), m[2]) if m else (0, line)


def package(entries, first_stored=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        if sum(len(data.encode("utf-8") if isinstance(data,str) else data) for data in entries.values()) > MAX_FILE:
            raise DocumentError("office package exceeds safe expansion limit")
        for i, (name, data) in enumerate(entries.items()):
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_STORED if first_stored and i == 0 else zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def docx_entries(text):
    rows = []
    for line in text.split("\n"):
        level, value = heading(line)
        props = f'<w:pPr><w:pStyle w:val="Heading{level}"/></w:pPr>' if level else ""
        # Represent tabs as explicit OOXML tab runs.
        parts = "<w:tab/>".join(f'<w:t xml:space="preserve">{escape(p)}</w:t>' for p in value.split("\t"))
        rows.append(f"<w:p>{props}<w:r>{parts}</w:r></w:p>")
    styles = "".join(
        f'<w:style w:type="paragraph" w:styleId="Heading{i}"><w:name w:val="heading {i}"/>'
        f'<w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:outlineLvl w:val="{i-1}"/></w:pPr>'
        f'<w:rPr><w:b/><w:sz w:val="{max(24, 36-i*2)}"/></w:rPr></w:style>' for i in range(1, 7))
    return {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>',
        "_rels/.rels": '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/_rels/document.xml.rels": '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        "word/styles.xml": f'<w:styles xmlns:w="{W}"><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:rPr><w:sz w:val="22"/></w:rPr></w:style>{styles}</w:styles>',
        "word/document.xml": f'<w:document xmlns:w="{W}"><w:body>{"".join(rows)}<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr></w:body></w:document>',
    }


def odt_inline(text):
    return "".join(f'<text:s text:c="{len(part)}"/>' if part.startswith(" ") else "<text:tab/>" if part == "\t" else escape(part) for part in re.findall(r" +|\t|[^ \t]+", text))


def odt_entries(text):
    rows = []
    for line in text.split("\n"):
        level, value = heading(line)
        value = odt_inline(value)
        rows.append(f'<text:h text:outline-level="{level}">{value}</text:h>' if level else f"<text:p>{value}</text:p>")
    return {
        "mimetype": "application/vnd.oasis.opendocument.text",
        "content.xml": f'<office:document-content xmlns:office="{O}" xmlns:text="{T}" office:version="1.3"><office:body><office:text>{"".join(rows)}</office:text></office:body></office:document-content>',
        "META-INF/manifest.xml": f'<manifest:manifest xmlns:manifest="{M}" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>',
    }


def archive(raw):
    if len(raw) > MAX_FILE:
        raise DocumentError("file exceeds limit")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            infos = z.infolist()
            if len(infos) > 256 or sum(i.file_size for i in infos) > MAX_FILE:
                raise DocumentError("office archive exceeds safe expansion limit")
            names = [i.filename for i in infos]
            if len(set(names)) != len(names):
                raise DocumentError("duplicate office package member")
            for i in infos:
                p = PurePosixPath(i.filename)
                if p.is_absolute() or ".." in p.parts or "\\" in i.filename or i.flag_bits & 1:
                    raise DocumentError("unsafe office package")
            return {i.filename: z.read(i) for i in infos if not i.is_dir()}
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError) as e:
        raise DocumentError("invalid or unsupported office package") from e


def xml(data):
    # Refuse DTDs, entity declarations and non-UTF8 XML before parsing.
    try:
        text = data.decode("utf-8-sig")
        if "\x00" in text or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            raise DocumentError("unsafe XML")
        return ET.fromstring(text)
    except (UnicodeError, ET.ParseError) as e:
        raise DocumentError("invalid or unsupported XML") from e


def office_text(ext, raw):
    members = archive(raw)
    from .office_managed import source
    managed_source = source(ext,members)
    if managed_source is not None:
        return managed_source, True
    name = "word/document.xml" if ext == ".docx" else "content.xml"
    if name not in members:
        raise DocumentError("missing office document body")
    tree = xml(members[name])
    rows = []
    count = 0
    def add_row(value):
        nonlocal count
        count += len(value.encode("utf-8")) + 1
        if count > MAX_TEXT + 1:
            raise DocumentError("office text exceeds limit")
        rows.append(value)
    if ext == ".docx":
        for p in tree.iter(f"{{{W}}}p"):
            style = p.find(f"{{{W}}}pPr/{{{W}}}pStyle")
            prefix = ""
            if style is not None:
                val = style.get(f"{{{W}}}val", "")
                if re.fullmatch("Heading[1-6]", val):
                    prefix = "#" * int(val[-1]) + " "
            value = "".join(n.text or "" if n.tag == f"{{{W}}}t" else "\t" if n.tag == f"{{{W}}}tab" else "\n" if n.tag == f"{{{W}}}br" else "" for n in p.iter())
            add_row(prefix + value)
    else:
        def inline(node):
            pieces = []
            size = 0
            def add(value):
                nonlocal size
                size += len(value.encode("utf-8"))
                if size > MAX_TEXT:
                    raise DocumentError("ODT text exceeds limit")
                pieces.append(value)
            def walk(current, depth=0):
                if depth > 64:
                    raise DocumentError("ODT nesting exceeds limit")
                add(current.text or "")
                for child in current:
                    if child.tag == f"{{{T}}}s":
                        count = int(child.get(f"{{{T}}}c", "1"))
                        if not 1 <= count <= MAX_TEXT - size:
                            raise DocumentError("invalid ODT space count")
                        add(" " * count)
                    elif child.tag == f"{{{T}}}tab":
                        add("\t")
                    elif child.tag == f"{{{T}}}line-break":
                        add("\n")
                    else:
                        walk(child, depth + 1)
                    add(child.tail or "")
            walk(node)
            return "".join(pieces)
        body = tree.find(f"{{{O}}}body/{{{O}}}text")
        if body is None:
            raise DocumentError("missing ODT text")
        for p in body.iter():
            if p.tag in (f"{{{T}}}h", f"{{{T}}}p"):
                level = int(p.get(f"{{{T}}}outline-level", "0"))
                add_row(("#" * level + " " if 1 <= level <= 6 else "") + inline(p))
    text = validate_text("\n".join(rows))
    # Only exact lossless round-trips are writable. Imported complex files are read-only.
    expected = docx_entries(text) if ext == ".docx" else odt_entries(text)
    managed = members == {k: v.encode("utf-8") for k, v in expected.items()}
    return text, managed


def read(ext, raw):
    if ext in (".md", ".txt"):
        return validate_plain(raw.decode("utf-8")), True
    if ext in (".docx", ".odt"):
        return office_text(ext, raw)
    if ext in MANAGED_ONLY:
        from .structured_managed import read as managed_read
        return managed_read(ext,raw)
    raise DocumentError("format is export-only or unsupported")


def render(ext, text, *, language=None):
    text = validate_text(text)
    if language is not None and ext not in (".html",".epub"):
        raise DocumentError("language metadata supported only for HTML/EPUB")
    if ext in (".md", ".txt"):
        return text.encode("utf-8")
    if ext == ".docx":
        return package(docx_entries(text))
    if ext == ".odt":
        return package(odt_entries(text), first_stored=True)
    if ext == ".html":
        from .htmlrender import render as render_html
        return render_html(text,"en" if language is None else language)
    if ext in (".xlsx",".pptx"):
        from .structured_office import workbook,deck
        return workbook(text) if ext==".xlsx" else deck(text)
    if ext == ".epub":
        from .epub import render as render_epub
        return render_epub(text,"en" if language is None else language)
    if ext == ".rtf":
        from .rtf import render as render_rtf
        return render_rtf(text)
    if ext == ".pdf":
        from .pdf_render import render as render_pdf
        return render_pdf(text)
    raise DocumentError("unsupported output format")
