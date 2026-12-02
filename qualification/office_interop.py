"""Independent reader acceptance; never opens real user documents."""
import io
from importlib.metadata import version
from docx import Document as Word
from odfdo import Document as Odf
from documentor import formats,office_managed,office_rich

SOURCE="# Family plan\n\n**Bold** and *italic*\n| Name | Value |\n| --- | --- |\n| Café | Example |\n"

def verify_word(raw):
    doc=Word(io.BytesIO(raw))
    assert doc.paragraphs[0].text=="Family plan"
    assert doc.paragraphs[0].style.style_id=="Heading1"
    assert any(run.bold and run.text=="Bold" for p in doc.paragraphs for run in p.runs)
    assert any(run.italic and run.text=="italic" for p in doc.paragraphs for run in p.runs)
    assert len(doc.tables)==1 and doc.tables[0].cell(1,0).text=="Café"
    return doc

def verify_odf(raw):
    doc=Odf(io.BytesIO(raw))
    assert "Bold and italic" in doc.body.text_content
    assert len(doc.body.get_tables())==1
    assert "Café" in doc.body.get_tables()[0].text_content
    return doc

def main():
    assert version("python-docx")=="1.2.0"
    assert version("odfdo")=="3.27.4"
    for ext,reader in ((".docx",verify_word),(".odt",verify_odf)):
        styled=reader(office_rich.render(ext,SOURCE))
        if ext==".docx":
            normal=styled.styles["Normal"]
            assert str(normal.font.color.rgb)=="202020"
            assert normal.font.size.pt==12
            assert abs(normal.paragraph_format.line_spacing-1.55)<0.001
        raw=office_managed.render(ext,SOURCE)
        reader(raw)
        assert formats.read(ext,raw)==(SOURCE,True)
        print("PASS independent reader",ext,"rich and managed package / native tables and styled text",flush=True)
    word=verify_word(office_managed.render(".docx",SOURCE))
    word.paragraphs[0].text="External modification"
    output=io.BytesIO()
    word.save(output)
    text,editable=formats.read(".docx",output.getvalue())
    assert not editable and "External modification" in text and text!=SOURCE
    print("PASS externally edited managed DOCX is read-only; visible text extracted",flush=True)

if __name__=="__main__":
    main()
