"""Static Rich Text Format export. No objects, fields or external resources."""
from .formats import validate_text
from .office_rich import blocks, spans


def escaped(text):
    out=[]
    for ch in text:
        if ch in "\\{}":
            out.append("\\"+ch)
        elif ch=="\t":
            out.append(r"\tab ")
        elif 32<=ord(ch)<=126:
            out.append(ch)
        else:
            raw=ch.encode("utf-16-le")
            for i in range(0,len(raw),2):
                out.append(r"\u"+str(int.from_bytes(raw[i:i+2],"little",signed=True))+"?")
    return "".join(out)


def inline(text):
    controls={"bold":r"\b ","italic":r"\i ","code":r"\f1 "}
    return "".join("{"+controls[kind]+escaped(value)+"}" if kind else escaped(value) for kind,value in spans(text))


def render(text):
    validate_text(text)
    rows=[r"{\rtf1\ansi\ansicpg1252\uc1\deff0{\fonttbl{\f0 Arial;}{\f1 Courier New;}}\paperw12240\paperh15840\margl1440\margr1440\margt1440\margb1440 "]
    for kind,value in blocks(text):
        if kind=="table":
            # Fixed-width native RTF table, bounded by the shared block parser.
            width=9360//len(value[0])
            for i,row in enumerate(value):
                rows.append(r"\trowd\trgaph108"+ "".join(r"\cellx"+str(width*(j+1)) for j in range(len(row)))+" ")
                for cell in row:
                    rows.append(r"\pard\intbl "+(r"{\b "+inline(cell)+"}" if i==0 else inline(cell))+r"\cell ")
                rows.append(r"\row ")
            continue
        prefix=r"\pard\f0\fs22 "
        if kind.startswith("h"):
            prefix+=r"\keepn\b\fs"+str(max(24,36-int(kind[1:])*2))+" "
        elif kind=="code":
            prefix+=r"\f1 "
        elif kind=="quote":
            prefix+=r"\li360\i "
        elif kind=="bullet":
            prefix+=r"\li360\fi-180 "
            value="• "+value
        elif kind=="number":
            prefix+=r"\li360\fi-180 "
            value=str(value[0])+". "+value[1]
        rows.append("{"+prefix+(escaped(value) if kind=="code" else inline(value))+r"\par}")
    return ("".join(rows)+"}").encode("ascii")
