"""Local PDF output with a bounded, explicitly qualified Unicode repertoire."""
import io
import stat
import unicodedata
from pathlib import Path
from html import escape
from .formats import DocumentError, heading, MAX_FILE

FONT_DIR=Path("/usr/share/fonts/truetype/dejavu")
FONT_FILES={"GCUnicodeRegular":"DejaVuSans.ttf","GCUnicodeBold":"DejaVuSans-Bold.ttf"}
# License notice travels with the embedded font subsets as PDF metadata.
FONT_NOTICE="""Copyright (c) 2003 by Bitstream, Inc. All Rights Reserved.
Bitstream Vera is a trademark of Bitstream, Inc.
DejaVu changes are in public domain.

Permission is hereby granted, free of charge, to any person obtaining a copy
of the fonts accompanying this license ("Fonts") and associated
documentation files (the "Font Software"), to reproduce and distribute the
Font Software, including without limitation the rights to use, copy, merge,
publish, distribute, and/or sell copies of the Font Software, and to permit
persons to whom the Font Software is furnished to do so, subject to the
following conditions:

The above copyright and trademark notices and this permission notice shall
be included in all copies of one or more of the Font Software typefaces.

The Font Software may be modified, altered, or added to, and in particular
the designs of glyphs or characters in the Fonts may be modified and
additional glyphs or characters may be added to the Fonts, only if the fonts
are renamed to names not containing either the words "Bitstream" or the word
"Vera".

This License becomes null and void to the extent applicable to Fonts or Font
Software that has been modified and is distributed under the "Bitstream
Vera" names.

The Font Software may be sold as part of a larger software package but no
copy of one or more of the Font Software typefaces may be sold by itself.

THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF COPYRIGHT, PATENT,
TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL BITSTREAM OR THE GNOME
FOUNDATION BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, INCLUDING
ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES,
WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF
THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM OTHER DEALINGS IN
THE FONT SOFTWARE.

Except as contained in this notice, the names of Gnome, the Gnome
Foundation, and Bitstream Inc., shall not be used in advertising or
otherwise to promote the sale, use or other dealings in this Font Software
without prior written authorization from the Gnome Foundation or Bitstream
Inc., respectively. For further information, contact: fonts at gnome dot
org."""


def trusted_font(path):
    # Only the fixed system font package; no document-controlled font paths.
    for entry in (path,*path.parents):
        info=entry.lstat()
        if info.st_uid!=0 or info.st_mode&0o022:
            raise DocumentError("system PDF font path is not trusted")
        if entry==path:
            if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=4*1024*1024:
                raise DocumentError("invalid system PDF font")
        elif not stat.S_ISDIR(info.st_mode):
            raise DocumentError("system PDF font directory is not trusted")
    return str(path)

def supported_character(ch):
    if ch in "\n\t":
        return True
    # No shaping or bidirectional layout claims. Combining marks, controls,
    # format characters, unsupported scripts and emoji fail closed.
    if unicodedata.category(ch)[0] in ("M","C") or unicodedata.bidirectional(ch) in ("R","AL","AN"):
        return False
    try:
        ch.encode("cp1252")
        return True
    except UnicodeEncodeError:
        n=ord(ch)
        return (0x0100<=n<=0x024f or 0x0370<=n<=0x052f
                or 0x1e00<=n<=0x1fff or 0x2c60<=n<=0x2c7f
                or 0xa640<=n<=0xa69f or 0xa720<=n<=0xa7ff)

def render(text):
    try:
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfgen import canvas
    except ImportError as exc:
        raise DocumentError("PDF requires the optional reportlab dependency") from exc
    if any(not supported_character(ch) for ch in text):
        raise DocumentError("PDF supports Latin, Greek and Cyrillic without combining marks or complex shaping; use DOCX/ODT for other text")
    try:
        text.encode("cp1252")
        unicode_needed=False
    except UnicodeEncodeError:
        unicode_needed=True
    styles=getSampleStyleSheet()
    if unicode_needed:
        try:
            fonts={name:TTFont(name,trusted_font(FONT_DIR/file)) for name,file in FONT_FILES.items()}
        except (OSError, ValueError) as exc:
            raise DocumentError("Unicode PDF requires trusted system DejaVu Sans regular and bold fonts") from exc
        for name,font in fonts.items():
            if any(not font.face.charToGlyph.get(ord(ch)) for ch in set(text)-{"\n","\t"}):
                raise DocumentError("PDF font does not cover every requested character")
            pdfmetrics.registerFont(font)
        styles["BodyText"].fontName="GCUnicodeRegular"
        for level in range(1,7):
            styles[f"Heading{level}"].fontName="GCUnicodeBold"
    # Keep the existing safe headings/plain-text rendering contract.
    if text.count("\n")>10000 or any(len(line)>4096 for line in text.split("\n")):
        raise DocumentError("PDF line limit exceeded")
    story=[]
    for line in text.split("\n"):
        level,value=heading(line)
        story.append(Paragraph(escape(value).replace("\t","    "),styles[f"Heading{level}" if level else "BodyText"]) if value else Spacer(1,7))
    out=io.BytesIO()
    def invariant_canvas(*args,**kwargs):
        kwargs["invariant"]=1
        return canvas.Canvas(*args,**kwargs)
    SimpleDocTemplate(out,pagesize=A4,title="Document",author="",subject=FONT_NOTICE if unicode_needed else "").build(story,canvasmaker=invariant_canvas)
    raw=out.getvalue()
    if len(raw)>MAX_FILE:
        raise DocumentError("PDF output exceeds limit")
    return raw
