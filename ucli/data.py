"""Local checks for CSV, JSON Lines and TOML text. No type guessing or evaluation."""
import csv
import io
import json

from .text import read

SHOWN = 50


def _rows(path):
    content = read(path).removeprefix("\ufeff")
    if not content.strip():
        raise ValueError("file is empty")
    first = content.splitlines()[0]
    # Most columns in the header wins; a tie keeps the comma.
    delimiter = max(",;\t|", key=lambda mark: len(next(csv.reader([first], delimiter=mark), [])))
    reader = csv.reader(io.StringIO(content, newline=""), delimiter=delimiter, strict=True)
    try:
        rows = [(reader.line_num, row) for row in reader if row]
    except csv.Error as error:
        raise ValueError(f"invalid CSV near line {reader.line_num}: {error}") from None
    return delimiter, rows


def _inspect(path):
    delimiter, rows = _rows(path)
    header = rows[0][1]
    names = [name.strip() for name in header]
    uneven = [line for line, row in rows[1:] if len(row) != len(header)]
    blank = sum(not name for name in names)
    repeated = len(names) - blank - len({name for name in names if name})
    return {"ok": not (uneven or blank or repeated), "delimiter": delimiter, "columns": len(header),
            "rows": len(rows) - 1, "blank_headers": blank, "repeated_headers": repeated,
            "uneven_rows_total": len(uneven), "uneven_row_lines": uneven[:SHOWN]}, rows


def csv_check(path):
    return _inspect(path)[0]


def csv_to_json(path):
    """Convert a clean CSV file to records. Every value stays text."""
    report, rows = _inspect(path)
    if not report["ok"]:
        raise ValueError("CSV has uneven rows or unclear headers; run data csv-check first")
    names = [name.strip() for name in rows[0][1]]
    return [dict(zip(names, row)) for _, row in rows[1:]]


def _constant(value):
    raise ValueError("non-standard JSON constant")


def jsonl_check(path):
    records, blank, invalid = 0, 0, []
    for number, line in enumerate(read(path).removeprefix("\ufeff").split("\n"), 1):
        if not line.strip():
            blank += 1
            continue
        records += 1
        try:
            json.loads(line, parse_constant=_constant)
        except (ValueError, RecursionError):
            invalid.append(number)
    if not records:
        raise ValueError("file has no records")
    # A final newline is normal and is not a blank record.
    if read(path).endswith("\n"):
        blank -= 1
    return {"ok": not invalid, "records": records, "blank_lines": blank,
            "invalid_total": len(invalid), "invalid_lines": invalid[:SHOWN]}


def toml_check(path):
    try:
        import tomllib
    except ImportError:
        raise ValueError("TOML checks need Python 3.11 or newer") from None
    return {"valid": True, "top_level_keys": len(tomllib.loads(read(path)))}
