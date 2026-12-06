"""Bounded native workbook and slide exports from explicit JSON text sources.

No raw formula strings, links, macros, images, embedded objects, or external fetches.
Spreadsheet generation uses standard-library OOXML; presentations use the
optional reviewed python-pptx library and its bundled blank layout.
"""
from decimal import Decimal
from html import escape
import io
import json
import re
from . import formats as f
from .sheet_calculations import calculate, MAX_FORMULAS, MAX_REFERENCES
from .style_profile import TOKENS

SS="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG="http://schemas.openxmlformats.org/package/2006/relationships"
CT="http://schemas.openxmlformats.org/package/2006/content-types"
XTYPE="application/vnd.openxmlformats-officedocument.spreadsheetml."
MAX_CELLS=16000
ESCAPE_PATTERN=re.compile(r"_x[0-9a-fA-F]{4}_",re.IGNORECASE)

def parse(text):
    f.validate_text(text)
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:
                raise f.DocumentError("duplicate structured source key")
            result[key]=value
        return result
    def bad(_):
        raise f.DocumentError("non-finite numbers are unsupported")
    try:
        return json.loads(text,object_pairs_hook=pairs,parse_float=Decimal,
                          parse_int=Decimal,parse_constant=bad)
    except (ValueError,RecursionError,ArithmeticError) as exc:
        raise f.DocumentError("invalid structured Office JSON source") from exc

def exact(obj,keys):
    if type(obj) is not dict or set(obj)!=set(keys):
        raise f.DocumentError("invalid structured Office fields")

def string(value,limit, *, single=False):
    f.validate_text(value)
    if len(value.encode("utf-16-le"))//2>limit or (single and any(c in value for c in "\n\t")):
        raise f.DocumentError("structured Office text exceeds field limit")
    return value

def excel_text(value):
    # Independent readers disagree on OOXML escape decoding. Refuse instead
    # of silently changing user text in an exported workbook.
    if ESCAPE_PATTERN.search(value):
        raise f.DocumentError("reserved OOXML escape sequence; use different literal text")
    return escape(value)


def column(index):
    name=""
    while index:
        index,rem=divmod(index-1,26)
        name=chr(65+rem)+name
    return name

def cell(value,col,row,header=False):
    addr=column(col)+str(row)
    style=' s="1"' if header else ""
    if value is None:
        return f'<c r="{addr}"{style}/>'
    if type(value) is bool:
        return f'<c r="{addr}" t="b"{style}><v>{int(value)}</v></c>'
    if type(value) is Decimal:
        # Excel numbers are double precision, not arbitrary exact decimals.
        if (not value.is_finite() or len(value.as_tuple().digits)>15
                or abs(value.as_tuple().exponent)>307
                or (value and not -307<=value.adjusted()<=307)):
            raise f.DocumentError("number outside supported Excel precision/range; use a string")
        return f'<c r="{addr}" t="n"{style}><v>{value}</v></c>'
    text=excel_text(string(value,32767))
    return f'<c r="{addr}" t="inlineStr"{style}><is><t xml:space="preserve">{text}</t></is></c>'

def workbook(text,*,profile=True):
    obj=parse(text)
    exact(obj,["sheets"])
    sheets=obj["sheets"]
    if type(sheets) is not list or not 1<=len(sheets)<=16:
        raise f.DocumentError("workbook requires 1–16 sheets")
    names=set()
    entries={}
    overrides=[]
    rels=[]
    listings=[]
    total=0
    formula_count=0
    reference_count=0
    for i,sheet in enumerate(sheets,1):
        if type(sheet) is not dict or not {"name","rows"}<=set(sheet) or set(sheet)-{"name","rows","chart"}:
            raise f.DocumentError("invalid worksheet fields")
        name=string(sheet["name"],31,single=True)
        if not name.strip() or name[0]=="'" or name[-1]=="'" or re.search(r"[\[\]:*?/\\]",name) or name.casefold() in names or name.casefold()=="history":
            raise f.DocumentError("invalid or duplicate worksheet name")
        names.add(name.casefold())
        rows=sheet["rows"]
        if type(rows) is not list or not 1<=len(rows)<=4096:
            raise f.DocumentError("worksheet requires 1–4096 rows")
        if type(rows[0]) is not list or not 1<=len(rows[0])<=64:
            raise f.DocumentError("worksheet requires 1–64 columns")
        width=len(rows[0])
        xmlrows=[]
        prior=[]
        for j,row in enumerate(rows,1):
            if type(row) is not list or len(row)!=width:
                raise f.DocumentError("worksheet rows must be rectangular")
            total+=width
            if total>MAX_CELLS:
                raise f.DocumentError("workbook cell limit exceeded")
            rendered=[]
            resolved=[]
            for k,value in enumerate(row,1):
                if type(value) is dict:
                    exact(value,["calculation"])
                    if j==1:
                        raise f.DocumentError("calculations are forbidden in header rows")
                    formula,result,nrefs=calculate(value["calculation"],prior,width,j)
                    formula_count+=1
                    reference_count+=nrefs
                    if formula_count>MAX_FORMULAS or reference_count>MAX_REFERENCES:
                        raise f.DocumentError("workbook calculation limit exceeded")
                    rendered.append(f'<c r="{column(k)}{j}" t="n"><f>{formula}</f><v>{result}</v></c>')
                    resolved.append(result)
                else:
                    rendered.append(cell(value,k,j,j==1))
                    resolved.append(value)
            prior.append(resolved)
            xmlrows.append(f'<row r="{j}">{"".join(rendered)}</row>')
        entries[f"xl/worksheets/sheet{i}.xml"]=f'<worksheet xmlns="{SS}"><dimension ref="A1:{column(width)}{len(rows)}"/><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="15"/><cols><col min="1" max="{width}" width="22" customWidth="1"/></cols><sheetData>{"".join(xmlrows)}</sheetData></worksheet>'
        if "chart" in sheet:
            from .sheet_charts import chart_parts
            parts,extra=chart_parts(sheet["chart"],name,prior,width,i)
            entries.update(parts)
            overrides.extend(extra)
            path=f"xl/worksheets/sheet{i}.xml"
            entries[path]=entries[path].replace(f'<worksheet xmlns="{SS}">',f'<worksheet xmlns="{SS}" xmlns:r="{REL}">').replace("</worksheet>",'<drawing r:id="rId1"/></worksheet>')
        overrides.append(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="{XTYPE}worksheet+xml"/>')
        rels.append(f'<Relationship Id="rId{i}" Type="{REL}/worksheet" Target="worksheets/sheet{i}.xml"/>')
        listings.append(f'<sheet name="{excel_text(name)}" sheetId="{i}" r:id="rId{i}"/>')
    styles=f'<styleSheet xmlns="{SS}"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
    if profile:
        # Native print equivalents of the pinned web color/body tokens.
        ink="FF"+TOKENS["text"][1:]
        tonal="FF"+TOKENS["surface-tonal"][1:]
        if TOKENS["type-body"]!="1rem":
            raise f.DocumentError("unreviewed body typography token")
        styles=styles.replace('<sz val="11"/>',f'<sz val="12"/><color rgb="{ink}"/>')
        styles=styles.replace('<fills count="2">','<fills count="3">').replace('</fills>',f'<fill><patternFill patternType="solid"><fgColor rgb="{tonal}"/><bgColor indexed="64"/></patternFill></fill></fills>')
        styles=styles.replace('fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"','fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"')
        for name in entries:
            if re.fullmatch(r"xl/worksheets/sheet[0-9]+\.xml",name):
                entries[name]=entries[name].replace('defaultRowHeight="15"','defaultRowHeight="19"')
    entries.update({
        "[Content_Types].xml":f'<Types xmlns="{CT}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="{XTYPE}sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="{XTYPE}styles+xml"/>{"".join(overrides)}</Types>',
        "_rels/.rels":f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml":f'<workbook xmlns="{SS}" xmlns:r="{REL}"><bookViews><workbookView/></bookViews><sheets>{"".join(listings)}</sheets><calcPr calcId="0" fullCalcOnLoad="1"/></workbook>',
        "xl/_rels/workbook.xml.rels":f'<Relationships xmlns="{PKG}">{"".join(rels)}<Relationship Id="rIdStyles" Type="{REL}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml":styles,
    })
    return f.package(entries)

def deck(text,*,profile=True):
    obj=parse(text)
    exact(obj,["slides"])
    slides=obj["slides"]
    if type(slides) is not list or not 1<=len(slides)<=24:
        raise f.DocumentError("presentation requires 1–24 slides")
    for slide in slides:
        exact(slide,["title","body"])
        title=string(slide["title"],90,single=True)
        body=slide["body"]
        if not title.strip() or type(body) is not list or len(body)>6:
            raise f.DocumentError("slide requires a title and up to six body lines")
        for line in body:
            if not string(line,100,single=True).strip():
                raise f.DocumentError("slide body lines must not be empty")
    try:
        from pptx import Presentation
        from pptx.util import Inches,Pt
        from pptx.enum.text import MSO_AUTO_SIZE
        from pptx.dml.color import RGBColor
    except ImportError:
        raise f.DocumentError("PPTX requires the optional presentation dependency") from None
    prs=Presentation()
    prs.slide_width=Inches(13.333333)
    prs.slide_height=Inches(7.5)
    props=prs.core_properties
    props.title=slides[0]["title"]
    props.author=""
    props.last_modified_by=""
    props.comments=""
    props.keywords=""
    props.subject=""
    for spec in slides:
        slide=prs.slides.add_slide(prs.slide_layouts[6])
        if profile:
            slide.background.fill.solid()
            slide.background.fill.fore_color.rgb=RGBColor.from_string(TOKENS["surface"][1:])
        title=slide.shapes.add_textbox(Inches(.7),Inches(.45),Inches(11.9),Inches(1.3))
        tf=title.text_frame
        tf.word_wrap=True
        tf.auto_size=MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
        p=tf.paragraphs[0]
        p.text=spec["title"]
        p.font.size=Pt(34)
        p.font.bold=True
        if profile:
            p.font.color.rgb=RGBColor.from_string(TOKENS["text"][1:])
        body=slide.shapes.add_textbox(Inches(.7),Inches(2),Inches(11.9),Inches(4.85))
        tf=body.text_frame
        tf.word_wrap=True
        tf.auto_size=MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
        for j,line in enumerate(spec["body"]):
            p=tf.paragraphs[0] if j==0 else tf.add_paragraph()
            p.text=line
            p.font.size=Pt(22)
            p.space_after=Pt(10)
            if profile:
                p.font.color.rgb=RGBColor.from_string(TOKENS["text"][1:])
                p.line_spacing=float(TOKENS["line-body"])
    out=io.BytesIO()
    prs.save(out)
    raw=out.getvalue()
    # Existing archive expansion cap plus explicit external relationship check.
    members=f.archive(raw)
    for name,data in members.items():
        if name.endswith(".rels") and any(n.get("TargetMode")=="External" for n in f.xml(data)):
            raise f.DocumentError("external presentation relationship rejected")
    return raw
