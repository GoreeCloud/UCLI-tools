"""Explicit, bounded local worksheet formulas. Never parse raw Excel formulas.

References are generated from validated coordinates, not interpolated expressions.
Only earlier rows of the same sheet may be referenced, avoiding cycles and
forward references. Decimal cache values are calculated locally; Excel may
recalculate using its own floating-point precision after editing.
"""
from decimal import Decimal, localcontext, InvalidOperation
import re
from .formats import DocumentError

REF=re.compile(r"([A-Z]{1,2})([1-9][0-9]{0,3})\Z")
OPS={"sum","average","min","max","count","add","subtract","multiply","divide"}
MAX_FORMULAS=512
MAX_REFERENCES=16384

def address(ref,width,row):
    m=REF.fullmatch(ref) if type(ref) is str else None
    if not m:
        raise DocumentError("formula requires a canonical local A1 cell reference")
    col=0
    for ch in m[1]:
        col=col*26+ord(ch)-64
    r=int(m[2])
    if not 2<=r<row or not 1<=col<=width:
        raise DocumentError("formula references must be in earlier data rows of the same sheet")
    return r,col

def numeric(value):
    if (type(value) is not Decimal or not value.is_finite()
            or len(value.as_tuple().digits)>15 or abs(value.as_tuple().exponent)>307
            or (value and not -307<=value.adjusted()<=307)):
        raise DocumentError("formula result exceeds supported Excel precision or range")
    return value

def calculate(spec,prior,width,row):
    if type(spec) is not dict or set(spec)!={"op","refs"}:
        raise DocumentError("formula requires exactly op and refs")
    op,refs=spec["op"],spec["refs"]
    if type(op) is not str or op not in OPS or type(refs) is not list or not 1<=len(refs)<=128:
        raise DocumentError("unsupported formula operation or reference count")
    if op in {"add","subtract","multiply","divide"} and len(refs)!=2:
        raise DocumentError("arithmetic formulas require exactly two references")
    coords=[address(ref,width,row) for ref in refs]
    if len(set(coords))!=len(coords):
        raise DocumentError("duplicate formula references are not allowed")
    values=[]
    for r,c in coords:
        value=prior[r-1][c-1]
        if type(value) is not Decimal:
            raise DocumentError("formula references must contain numeric data")
        values.append(numeric(value))
    with localcontext() as ctx:
        ctx.prec=15
        try:
            if op=="sum":
                result=sum(values,Decimal(0))
            elif op=="average":
                result=sum(values,Decimal(0))/Decimal(len(values))
            elif op=="min":
                result=min(values)
            elif op=="max":
                result=max(values)
            elif op=="count":
                result=Decimal(len(values))
            elif op=="add":
                result=values[0]+values[1]
            elif op=="subtract":
                result=values[0]-values[1]
            elif op=="multiply":
                result=values[0]*values[1]
            else:
                if not values[1]:
                    raise DocumentError("formula division by zero")
                result=values[0]/values[1]
        except (InvalidOperation,ArithmeticError) as exc:
            raise DocumentError("formula arithmetic failed") from exc
    numeric(result)
    if op in {"add","subtract","multiply","divide"}:
        operator={"add":"+","subtract":"-","multiply":"*","divide":"/"}[op]
        formula=refs[0]+operator+refs[1]
    else:
        formula=op.upper()+"("+",".join(refs)+")"
    return formula,result,len(refs)
