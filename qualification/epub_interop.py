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
        for i,(text,language) in enumerate([(t,"en") for t in SAMPLES]+[("# **Café** & thé\n## Détails\nBonjour","fr"),("# 中文\n## 文件\n內容","zh-Hant")]):
            file=Path(d)/("sample-"+str(i)+".epub")
            file.write_bytes(render(".epub",text,language=language))
            subprocess.run(["java","-jar",str(jar),str(file),"--failonwarnings"],check=True,timeout=90)
        print("PASS independent EPUBCheck: five synthetic packages (English, French and Traditional Chinese), no errors or warnings",flush=True)

if __name__=="__main__": main()
