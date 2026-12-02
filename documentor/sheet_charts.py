"""Static, bounded same-sheet charts in native DrawingML."""
from html import escape
from decimal import Decimal
from .formats import DocumentError
from .sheet_calculations import address

C="http://schemas.openxmlformats.org/drawingml/2006/chart"
A="http://schemas.openxmlformats.org/drawingml/2006/main"
D="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing"
R="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
P="http://schemas.openxmlformats.org/package/2006/relationships"
T="application/vnd.openxmlformats-officedocument."
def chart_parts(spec,sheet,prior,width,number):
    from .structured_office import column,string
    if type(spec) is not dict or set(spec)!={"type","title","categories","values"} or spec["type"] not in ("bar","line"):
        raise DocumentError("chart requires bar/line type, title, categories and values")
    title=string(spec["title"],90,single=True)
    if not title.strip():
        raise DocumentError("chart title is required")
    def get_range(refs):
        if type(refs) is not list or not 1<=len(refs)<=128:
            raise DocumentError("chart requires 1–128 explicit cell references")
        coords=[address(ref,width,len(prior)+1) for ref in refs]
        if any(c!=coords[0][1] or r!=coords[0][0]+i for i,(r,c) in enumerate(coords)):
            raise DocumentError("chart references must be one contiguous column of data rows")
        return coords
    cats=get_range(spec["categories"]); vals=get_range(spec["values"])
    if len(cats)!=len(vals):
        raise DocumentError("chart ranges must be equal length")
    labels=[prior[r-1][c-1] for r,c in cats]; nums=[prior[r-1][c-1] for r,c in vals]
    if any(type(v) is not str or not v.strip() or len(v)>100 for v in labels) or any(type(v) is not Decimal for v in nums):
        raise DocumentError("chart categories require text and values require numeric cells")
    def ref(coords):
        first,last=coords[0],coords[-1]
        return escape("'"+sheet.replace("'","''")+"'!$"+column(first[1])+"$"+str(first[0])+":$"+column(last[1])+"$"+str(last[0]))
    catcache="".join(f'<c:pt idx="{i}"><c:v>{escape(v)}</c:v></c:pt>' for i,v in enumerate(labels))
    numcache="".join(f'<c:pt idx="{i}"><c:v>{v}</c:v></c:pt>' for i,v in enumerate(nums))
    series=f'<c:ser><c:idx val="0"/><c:order val="0"/><c:cat><c:strRef><c:f>{ref(cats)}</c:f><c:strCache><c:ptCount val="{len(labels)}"/>{catcache}</c:strCache></c:strRef></c:cat><c:val><c:numRef><c:f>{ref(vals)}</c:f><c:numCache><c:formatCode>General</c:formatCode><c:ptCount val="{len(nums)}"/>{numcache}</c:numCache></c:numRef></c:val></c:ser>'
    axes='<c:axId val="100"/><c:axId val="200"/>'
    if spec["type"]=="bar":
        plot=f'<c:barChart><c:barDir val="col"/><c:grouping val="clustered"/>{series}{axes}</c:barChart>'
    else:
        plot=f'<c:lineChart><c:grouping val="standard"/>{series}{axes}</c:lineChart>'
    cat_axis='<c:catAx><c:axId val="100"/><c:scaling><c:orientation val="minMax"/></c:scaling><c:axPos val="b"/><c:crossAx val="200"/><c:crosses val="autoZero"/><c:auto val="1"/><c:lblAlgn val="ctr"/><c:lblOffset val="100"/></c:catAx>'
    val_axis='<c:valAx><c:axId val="200"/><c:scaling><c:orientation val="minMax"/></c:scaling><c:axPos val="l"/><c:majorGridlines/><c:crossAx val="100"/><c:crosses val="autoZero"/><c:crossBetween val="between"/></c:valAx>'
    chart=f'<c:chartSpace xmlns:c="{C}" xmlns:a="{A}"><c:chart><c:title><c:tx><c:rich><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{escape(title)}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title><c:plotArea><c:layout/>{plot}{cat_axis}{val_axis}</c:plotArea><c:plotVisOnly val="1"/></c:chart></c:chartSpace>'
    # Single chart, positioned to the right of all source cells.
    drawing=f'<xdr:wsDr xmlns:xdr="{D}" xmlns:a="{A}" xmlns:r="{R}"><xdr:twoCellAnchor><xdr:from><xdr:col>{width+1}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>1</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from><xdr:to><xdr:col>{width+9}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>17</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to><xdr:graphicFrame macro=""><xdr:nvGraphicFramePr><xdr:cNvPr id="1" name="Chart 1"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr><xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm><a:graphic><a:graphicData uri="{C}"><c:chart xmlns:c="{C}" r:id="rId1"/></a:graphicData></a:graphic></xdr:graphicFrame><xdr:clientData/></xdr:twoCellAnchor></xdr:wsDr>'
    def rel(kind,target):
        return f'<Relationships xmlns="{P}"><Relationship Id="rId1" Type="{R}/{kind}" Target="{target}"/></Relationships>'
    parts={f'xl/charts/chart{number}.xml':chart,f'xl/drawings/drawing{number}.xml':drawing,
           f'xl/drawings/_rels/drawing{number}.xml.rels':rel("chart",f"../charts/chart{number}.xml"),
           f'xl/worksheets/_rels/sheet{number}.xml.rels':rel("drawing",f"../drawings/drawing{number}.xml")}
    overrides=[f'<Override PartName="/xl/charts/chart{number}.xml" ContentType="{T}drawingml.chart+xml"/>',
               f'<Override PartName="/xl/drawings/drawing{number}.xml" ContentType="{T}drawing+xml"/>']
    return parts,overrides
