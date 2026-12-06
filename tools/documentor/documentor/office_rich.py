"""Explicit derivative exports using native Office runs and table elements.

The authoritative Markdown remains separate; these exports are intentionally
not round-trip editable by Documentor. No executable or external relationships.
"""
from html import escape
from . import formats as f
from .style_profile import TOKENS
from .htmlrender import INLINE, HEAD, BULLET, ORDERED, table_header, cells, FENCE

TABLE = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
FO = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"


def spans(text):
    last = 0
    for m in INLINE.finditer(text):
        if m.start() > last:
            yield "", text[last:m.start()]
        kind = next(i for i in (1,2,3) if m.group(i) is not None)
        yield {1:"code",2:"bold",3:"italic"}[kind], m.group(kind)
        last = m.end()
    if last < len(text):
        yield "",text[last:]


def blocks(text):
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if FENCE.fullmatch(line):
            start = i
            i += 1
            while i < len(lines) and lines[i].strip() != "```":
                i += 1
            if i < len(lines):
                for row in lines[start+1:i]:
                    yield "code", row
                i += 1
            else:
                for row in lines[start:]:
                    yield "plain",row
            continue
        head = HEAD.fullmatch(line)
        if head:
            yield "h"+str(len(head[1])),head[2]
            i += 1
            continue
        header = table_header(lines,i)
        if header:
            rows = [header]
            i += 2
            while i < len(lines):
                row = cells(lines[i])
                if len(row) != len(header):
                    break
                if len(rows) >= 256:
                    raise f.DocumentError("rich table exceeds 256 rows")
                rows.append(row)
                i += 1
            yield "table",rows
            continue
        bullet, ordered = BULLET.fullmatch(line), ORDERED.fullmatch(line)
        if bullet:
            yield "bullet",bullet[1]
        elif ordered:
            yield "number",(int(ordered[1]),ordered[2])
        elif line.startswith("> "):
            yield "quote",line[2:]
        else:
            yield "plain",line
        i += 1


def docx_run(text, style=""):
    prop = {"bold":"<w:b/>","italic":"<w:i/>","code":'<w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/>'}.get(style,"")
    parts = "<w:tab/>".join(f'<w:t xml:space="preserve">{escape(p)}</w:t>' for p in text.split("\t"))
    return "<w:r>"+(f"<w:rPr>{prop}</w:rPr>" if prop else "")+parts+"</w:r>"


def docx_para(text, style="", literal=False, bold=False):
    props = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ""
    runs = docx_run(text,"code" if style=="CodeBlock" else "bold" if bold else "") if literal or bold else "".join(docx_run(value,kind) for kind,value in spans(text))
    return f"<w:p>{props}{runs}</w:p>"


def docx(text):
    entries = f.docx_entries("")
    rows = []
    for kind,value in blocks(text):
        if kind == "table":
            width = 9360 // len(value[0])
            table = ['<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/><w:tblBorders>'+''.join(f'<w:{side} w:val="single" w:sz="4" w:color="888888"/>' for side in ("top","left","bottom","right","insideH","insideV"))+'</w:tblBorders></w:tblPr><w:tblGrid>'+f'<w:gridCol w:w="{width}"/>'*len(value[0])+'</w:tblGrid>']
            for n,row in enumerate(value):
                table.append("<w:tr>"+("<w:trPr><w:tblHeader/></w:trPr>" if n==0 else "")+"".join(f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/></w:tcPr>'+docx_para(cell,bold=n==0)+"</w:tc>" for cell in row)+"</w:tr>")
            rows.append("".join(table)+"</w:tbl>")
        elif kind.startswith("h"):
            rows.append(docx_para(value,"Heading"+kind[1:]))
        elif kind == "code":
            rows.append(docx_para(value,"CodeBlock",literal=True))
        elif kind == "quote":
            rows.append(docx_para(value,"BlockQuote"))
        elif kind == "bullet":
            rows.append(docx_para("• "+value,"ListLine"))
        elif kind == "number":
            rows.append(docx_para(str(value[0])+". "+value[1],"ListLine"))
        else:
            rows.append(docx_para(value))
    entries["word/document.xml"] = entries["word/document.xml"].replace("<w:body>", "<w:body>"+"".join(rows),1)
    # Retain an empty trailing paragraph from the base package.
    extra = ('<w:style w:type="paragraph" w:styleId="CodeBlock"><w:name w:val="Code Block"/><w:basedOn w:val="Normal"/><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/></w:rPr></w:style>'
             '<w:style w:type="paragraph" w:styleId="BlockQuote"><w:name w:val="Block Quote"/><w:basedOn w:val="Normal"/><w:pPr><w:ind w:left="360"/></w:pPr><w:rPr><w:i/></w:rPr></w:style>'
             '<w:style w:type="paragraph" w:styleId="ListLine"><w:name w:val="List Line"/><w:basedOn w:val="Normal"/><w:pPr><w:ind w:left="360" w:hanging="180"/></w:pPr></w:style>')
    entries["word/styles.xml"] = entries["word/styles.xml"].replace("</w:styles>",extra+"</w:styles>")
    return f.package(entries)


def odt_spans(text):
    styles = {"bold":"Strong","italic":"Emphasis","code":"Code"}
    return "".join(f'<text:span text:style-name="{styles[kind]}">{f.odt_inline(value)}</text:span>' if kind else f.odt_inline(value) for kind,value in spans(text))


def odt_para(text, style="", literal=False):
    attr = f' text:style-name="{style}"' if style else ""
    return f'<text:p{attr}>'+ (f.odt_inline(text) if literal else odt_spans(text))+"</text:p>"


def odt(text):
    entries = f.odt_entries("")
    rows = []
    count = 0
    for kind,value in blocks(text):
        if kind == "table":
            count += 1
            rows.append(f'<table:table table:name="Table{count}"><table:table-column table:number-columns-repeated="{len(value[0])}"/>')
            for n,row in enumerate(value):
                if n==0:
                    rows.append("<table:table-header-rows>")
                rows.append("<table:table-row>"+"".join('<table:table-cell office:value-type="string" table:style-name="Cell">'+odt_para(cell,"Header" if n==0 else "")+"</table:table-cell>" for cell in row)+"</table:table-row>")
                if n==0:
                    rows.append("</table:table-header-rows>")
            rows.append("</table:table>")
        elif kind.startswith("h"):
            rows.append(f'<text:h text:outline-level="{kind[1:]}">{odt_spans(value)}</text:h>')
        elif kind=="code":
            rows.append(odt_para(value,"CodeBlock",True))
        elif kind=="quote":
            rows.append(odt_para(value,"Quote"))
        elif kind=="bullet":
            rows.append(odt_para("• "+value,"ListLine"))
        elif kind=="number":
            rows.append(odt_para(str(value[0])+". "+value[1],"ListLine"))
        else:
            rows.append(odt_para(value))
    styles = ('<office:automatic-styles>'
              '<style:style style:name="Strong" style:family="text"><style:text-properties fo:font-weight="bold"/></style:style>'
              '<style:style style:name="Emphasis" style:family="text"><style:text-properties fo:font-style="italic"/></style:style>'
              '<style:style style:name="Code" style:family="text"><style:text-properties fo:font-family="monospace"/></style:style>'
              '<style:style style:name="CodeBlock" style:family="paragraph"><style:text-properties fo:font-family="monospace"/></style:style>'
              '<style:style style:name="Quote" style:family="paragraph"><style:paragraph-properties fo:margin-left="0.3in"/><style:text-properties fo:font-style="italic"/></style:style>'
              '<style:style style:name="ListLine" style:family="paragraph"><style:paragraph-properties fo:margin-left="0.3in" fo:text-indent="-0.15in"/></style:style>'
              '<style:style style:name="Header" style:family="paragraph"><style:text-properties fo:font-weight="bold"/></style:style>'
              '<style:style style:name="Cell" style:family="table-cell"><style:table-cell-properties fo:border="0.5pt solid #888888" fo:padding="0.06in"/></style:style>'
              '</office:automatic-styles>')
    entries["content.xml"] = (f'<office:document-content xmlns:office="{f.O}" xmlns:text="{f.T}" xmlns:style="{f.S}" xmlns:table="{TABLE}" xmlns:fo="{FO}" office:version="1.3">'+styles+"<office:body><office:text>"+"".join(rows)+"</office:text></office:body></office:document-content>")
    return f.package(entries,True)


def apply_profile(ext,raw):
    """Map verified web tokens to native print equivalents on derivatives only."""
    entries={name:data.decode("utf-8") for name,data in f.archive(raw).items()}
    color=TOKENS["text"]
    outline=TOKENS["outline"]
    line=str(round(float(TOKENS["line-body"])*240))
    pct=str(round(float(TOKENS["line-body"])*100))+"%"
    # CSS 1rem is 16px at the reference size, equivalent to 12pt.
    if TOKENS["type-body"]!="1rem":
        raise f.DocumentError("unreviewed body typography token")
    if ext==".docx":
        styles=entries["word/styles.xml"]
        anchor='<w:name w:val="Normal"/><w:rPr><w:sz w:val="22"/>'
        assert styles.count(anchor)==1
        styles=styles.replace(anchor,f'<w:name w:val="Normal"/><w:pPr><w:spacing w:line="{line}" w:lineRule="auto"/></w:pPr><w:rPr><w:color w:val="{color[1:]}"/><w:sz w:val="24"/>')
        entries["word/styles.xml"]=styles
        entries["word/document.xml"]=entries["word/document.xml"].replace('w:color="888888"',f'w:color="{outline[1:]}"')
    else:
        xml=entries["content.xml"]
        profile=(f'<style:style style:name="GCBody" style:family="paragraph"><style:paragraph-properties fo:line-height="{pct}"/><style:text-properties fo:color="{color}" fo:font-size="12pt"/></style:style>'
                 f'<style:style style:name="GCHeading" style:family="paragraph"><style:text-properties fo:color="{color}" fo:font-weight="bold"/></style:style>')
        xml=xml.replace("</office:automatic-styles>",profile+"</office:automatic-styles>",1)
        xml=xml.replace("<text:p>",'<text:p text:style-name="GCBody">').replace("<text:h text:outline-level=", '<text:h text:style-name="GCHeading" text:outline-level=')
        xml=xml.replace('fo:border="0.5pt solid #888888"',f'fo:border="0.5pt solid {outline}"')
        entries["content.xml"]=xml
    return f.package(entries,first_stored=ext==".odt")


def render(ext,text,*,profile=True):
    f.validate_text(text)
    if ext==".docx":
        raw=docx(text)
    elif ext==".odt":
        raw=odt(text)
    else:
        raise f.DocumentError("rich export supports DOCX and ODT only")
    return apply_profile(ext,raw) if profile else raw
