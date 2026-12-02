"""Independent EPUBCheck acceptance with synthetic documents only."""
import subprocess
import sys
import tempfile
from pathlib import Path
from documentor.formats import render

SAMPLES=(
    "# Family plan\n\n**Bold** and *italic*\n## Next section\nCafé 中文 🙂\n| Name | Value |\n| --- | --- |\n| Example | Text |\n",
    "Plain document without headings.\n- First\n- Second\n> Quotation\n",
    "# A & B\n## **Styled** heading\n<unsafe markup>\n",
)

def main():
    if len(sys.argv)!=2:
        raise SystemExit("Usage: epub_interop.py VERIFIED_EPUBCHECK_JAR")
    jar=Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="documentor-epub-qa-") as d:
        for i,text in enumerate(SAMPLES):
            file=Path(d)/("sample-"+str(i)+".epub")
            file.write_bytes(render(".epub",text))
            subprocess.run(["java","-jar",str(jar),str(file),"--failonwarnings"],check=True,timeout=90)
        print("PASS independent EPUBCheck: three synthetic packages, no errors or warnings",flush=True)

if __name__=="__main__": main()
