"""Read-back tests of generated synthetic XLSX and PPTX only."""
import io
import json
from importlib.metadata import version
from openpyxl import load_workbook
from pptx import Presentation
from documentor import formats

def main():
    assert version("openpyxl")=="3.1.5"
    assert version("python-pptx")=="1.0.2"
    source={"sheets":[{"name":"Family & plan","rows":[["Label","Value","Active"],["=1+1",12.25,True],["https://example.invalid",None,False],["Café 中文 🙂",123,"0012"],["line\nnext",0,"<tag>"]]},{"name":"Other","rows":[["Note"],["More"]]}]}
    wb=load_workbook(io.BytesIO(formats.render(".xlsx",json.dumps(source))))
    assert wb.sheetnames==["Family & plan","Other"]
    for sheet in source["sheets"]:
        ws=wb[sheet["name"]]
        assert list(ws.values)==[tuple(row) for row in sheet["rows"]]
        assert ws.freeze_panes=="A2" and ws["A1"].font.bold
        assert ws["A1"].font.sz==12 and ws["A1"].font.color.rgb=="FF202020"
        assert ws["A1"].fill.fgColor.rgb=="FFEEEEEE"
        assert ws["A2"].font.sz==12 and ws.sheet_format.defaultRowHeight==19
        assert all(c.data_type!="f" and c.hyperlink is None for row in ws for c in row)
    print("PASS independent openpyxl workbook reader: exact typed values, literal formula/URL text, Unicode, header and freeze pane",flush=True)
    for kind in ("bar","line"):
        source={"sheets":[{"name":"Family & plan","rows":[["Label","Value"],["A",12],["B",8],["Total",{"calculation":{"op":"sum","refs":["B2","B3"]}}]],"chart":{"type":kind,"title":"Budget","categories":["A2","A3"],"values":["B2","B3"]}}]}
        raw=formats.render(".xlsx",json.dumps(source))
        book=load_workbook(io.BytesIO(raw))
        sheet=book.active
        assert sheet["B4"].value=="=SUM(B2,B3)" and len(sheet._charts)==1
        assert load_workbook(io.BytesIO(raw),data_only=True).active["B4"].value==20
        chart=sheet._charts[0]
        assert chart.series[0].val.numRef.f=="'Family & plan'!$B$2:$B$3"
        assert [p.v for p in chart.series[0].val.numRef.numCache.pt]==[12,8]
        print("PASS independent openpyxl",kind,"chart, formula and cache",flush=True)
    slides={"slides":[{"title":"Family plan","body":["First step","Café 中文 🙂"]},{"title":"Next steps","body":[]}]}
    raw=formats.render(".pptx",json.dumps(slides))
    prs=Presentation(io.BytesIO(raw))
    assert len(prs.slides)==2 and prs.core_properties.author==""
    for expected,slide in zip(slides["slides"],prs.slides):
        assert [s.text for s in slide.shapes]==[expected["title"],"\n".join(expected["body"])]
        assert all(s.has_text_frame for s in slide.shapes)
        assert str(slide.background.fill.fore_color.rgb)=="FFFFFF"
        assert str(slide.shapes[0].text_frame.paragraphs[0].font.color.rgb)=="202020"
        if expected["body"]:
            p=slide.shapes[1].text_frame.paragraphs[0]
            assert str(p.font.color.rgb)=="202020" and abs(p.line_spacing-1.55)<0.001
    print("PASS python-pptx round-trip (same library): slide count, editable text boxes, Unicode, metadata",flush=True)
    ns={"a":"http://schemas.openxmlformats.org/drawingml/2006/main"}
    parts=formats.archive(raw)
    for name,data in parts.items():
        if name.endswith((".xml",".rels")):
            root=formats.xml(data)
            assert not any(e.get("TargetMode")=="External" for e in root.iter())
    assert [e.text for e in formats.xml(parts["ppt/slides/slide1.xml"]).findall(".//a:t",ns)]==["Family plan","First step","Café 中文 🙂"]
    print("PASS independent XML checks: no external relationships and native slide text",flush=True)
    from documentor import structured_managed
    from documentor.formats import DocumentError
    spreadsheet=json.dumps({"sheets":[{"name":"Budget","rows":[["Item","Value"],["Food",12],["Savings",8],["Total",{"calculation":{"op":"sum","refs":["B2","B3"]}}]],"chart":{"type":"line","title":"Budget","categories":["A2","A3"],"values":["B2","B3"]}}]},indent=2)
    for ext,source in ((".xlsx",spreadsheet),(".pptx",json.dumps(slides,indent=2,ensure_ascii=False))):
        raw=structured_managed.render(ext,source)
        assert structured_managed.read(ext,raw)==(source,True)
        if ext==".xlsx":
            doc=load_workbook(io.BytesIO(raw))
            assert doc.active["B4"].value=="=SUM(B2,B3)" and len(doc.active._charts)==1
            doc.active["A2"]="External edit"
        else:
            doc=Presentation(io.BytesIO(raw))
            assert doc.slides[0].shapes[0].text=="Family plan"
            doc.slides[0].shapes[0].text="External edit"
        out=io.BytesIO()
        doc.save(out)
        try:
            formats.read(ext,out.getvalue())
        except DocumentError:
            pass
        else:
            raise AssertionError("externally changed managed package was accepted")
        print("PASS managed",ext,"reader/reopen and external edit protection",flush=True)


if __name__=="__main__": main()
