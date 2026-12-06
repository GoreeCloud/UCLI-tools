import json
import unittest
from documentor import formats
from documentor.formats import DocumentError

NS={"x":"http://schemas.openxmlformats.org/spreadsheetml/2006/main"}

def formula(op,*refs):
    return {"calculation":{"op":op,"refs":list(refs)}}

def workbook(rows):
    return formats.render(".xlsx",json.dumps({"sheets":[{"name":"Budget","rows":rows}]}))

class FormulaTests(unittest.TestCase):
    def test_explicit_calculation_and_cache(self):
        raw=workbook([["Label","Amount"],["A",12],["B",8],["Total",formula("sum","B2","B3")],["Average",formula("average","B2","B3")],["Ratio",formula("divide","B4","B5")]])
        xml=formats.xml(formats.archive(raw)["xl/worksheets/sheet1.xml"])
        cells={c.get("r"):c for c in xml.findall(".//x:c",NS)}
        for addr,expr,value in (("B4","SUM(B2,B3)","20"),("B5","AVERAGE(B2,B3)","10"),("B6","B4/B5","2")):
            self.assertEqual(cells[addr].find("x:f",NS).text,expr)
            self.assertEqual(cells[addr].find("x:v",NS).text,value)
    def test_literal_strings_unchanged(self):
        raw=workbook([["Label"],["=WEBSERVICE(\"https://example.invalid\")"],["+1"],["@SUM(A1)"]])
        xml=formats.xml(formats.archive(raw)["xl/worksheets/sheet1.xml"])
        self.assertFalse(xml.findall(".//x:f",NS))
    def test_untrusted_references_rejected(self):
        for value in (formula("WEBSERVICE","B2"),formula("sum","[Other.xlsx]X!B2"),formula("sum","B2:B3"),formula("sum","B3"),formula("sum","B1"),formula("sum","ZZ2"),formula("sum","B2","B2"),{"formula":"=1+1"},formula("sum","$B$2"),formula("sum","B2+1")):
            with self.subTest(value=value),self.assertRaises(DocumentError):
                workbook([["Label","Amount"],["A",10],["Result",value]])
    def test_nonnumeric_and_zero(self):
        for prior,value in ((["A","12"],formula("sum","B2")),(["A",True],formula("sum","B2"))):
            with self.assertRaises(DocumentError):
                workbook([["Label","Amount"],prior,["Result",value]])
        with self.assertRaises(DocumentError):
            workbook([["Label","Amount"],["A",12],["B",0],["Result",formula("divide","B2","B3")]])
    def test_all_operations(self):
        rows=[["Label","Value"],["A",12],["B",3]]
        expected={"add":"15","subtract":"9","multiply":"36","divide":"4","min":"3","max":"12","count":"2"}
        for op in expected:
            rows.append([op,formula(op,"B2","B3")])
        xml=formats.xml(formats.archive(workbook(rows))["xl/worksheets/sheet1.xml"])
        for i,val in enumerate(expected.values(),4):
            self.assertEqual(xml.find(f'.//x:c[@r="B{i}"]/x:v',NS).text,val)

    def test_native_chart_and_rejected_ranges(self):
        sheet={"name":"Budget","rows":[["Label","Value"],["A",12],["B",8]],
               "chart":{"type":"bar","title":"Budget","categories":["A2","A3"],"values":["B2","B3"]}}
        raw=formats.render(".xlsx",json.dumps({"sheets":[sheet]}))
        entries=formats.archive(raw)
        self.assertIn("xl/charts/chart1.xml",entries)
        self.assertIn("xl/drawings/drawing1.xml",entries)
        for name,data in entries.items():
            if name.endswith((".xml",".rels")):
                self.assertFalse(any(n.get("TargetMode")=="External" for n in formats.xml(data).iter()))
        for bad in ({"values":["B3","B2"]},{"categories":["A2","B2"]},{"type":"external"},{"values":["B2","B4"]},{"values":["[Other.xlsx]B2","B3"]}):
            original=sheet["chart"]
            sheet["chart"]={**original,**bad}
            with self.assertRaises(DocumentError):
                formats.render(".xlsx",json.dumps({"sheets":[sheet]}))
            sheet["chart"]=original

if __name__=="__main__": unittest.main()
