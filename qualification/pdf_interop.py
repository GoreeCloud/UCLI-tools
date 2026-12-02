"""Synthetic PDF acceptance with independent Poppler extraction/rendering."""
import subprocess
import tempfile
from pathlib import Path
from documentor import formats

def main():
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)
        text="# Ελληνικά — Česky\nПривет Café & <tag>\n## Číslo\n"+"".join(f"Строка {i:03d} — Ελληνικά\n" for i in range(1,121))
        raw=formats.render(".pdf",text)
        assert raw==formats.render(".pdf",text)
        path=p/"test.pdf"
        path.write_bytes(raw)
        def run(*args):
            return subprocess.run(args,capture_output=True,text=True,check=True,timeout=60).stdout
        extracted=run("pdftotext","-enc","UTF-8",str(path),"-")
        assert "Ελληνικά — Česky" in extracted and "Привет Café & <tag>" in extracted and "Číslo" in extracted
        for i in range(1,121):
            assert f"Строка {i:03d} — Ελληνικά" in extracted
        fonts=run("pdffonts",str(path))
        embedded=[line for line in fonts.splitlines() if "DejaVuSans" in line]
        assert len(embedded)>=2 and all("yes yes yes" in " ".join(line.split()) for line in embedded)
        info=run("pdfinfo",str(path))
        assert "Bitstream" in info
        pages=int(next(line.split(":")[1] for line in info.splitlines() if line.startswith("Pages:")))
        assert 2<=pages<=6
        run("pdftoppm","-r","72","-gray",str(path),str(p/"page"))
        # PGM raster check: every page has visible marks entirely inside margins.
        files=sorted(p.glob("page-*.pgm"))
        assert len(files)==pages
        for file in files:
            with file.open("rb") as stream:
                assert stream.readline().strip()==b"P5"
                w,h=map(int,stream.readline().split())
                assert stream.readline().strip()==b"255"
                pixels=stream.read()
                assert len(pixels)==w*h
                marks=[i for i,v in enumerate(pixels) if v<180]
                assert marks
                assert all(45<=i%w<w-45 and 45<=i//w<h-45 for i in marks)
        print(f"PASS Poppler: 120 Unicode lines, embedded subset fonts/ToUnicode, {pages} rendered pages inside margins, license metadata, deterministic bytes",flush=True)

if __name__=="__main__": main()
