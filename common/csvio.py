import csv
import sys
from typing import Any, Dict, List, Sequence


def read_csv_rows(path: str) -> tuple[List[str], List[Dict[str, str]]]:
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        headers: List[str] = reader.fieldnames or []
        rows = list(reader)
    return headers, rows


def write_csv_rows(path: str, rows: Sequence[Dict[str, Any]], fieldnames: Sequence[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(fieldnames))
        writer.writeheader()
        writer.writerows(rows)


def write_stdout_csv(rows: Sequence[Dict[str, Any]], fieldnames: Sequence[str]) -> None:
    writer = csv.DictWriter(sys.stdout, fieldnames=list(fieldnames))
    writer.writeheader()
    writer.writerows(rows)
