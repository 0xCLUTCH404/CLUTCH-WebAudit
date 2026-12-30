"""Small, dependency-free contract for structured local analysis reports."""
from dataclasses import dataclass, field
import csv
import io
import json
import math
import os
import stat
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    kind: str = "text"  # text, choice, file, files, directory, save, secret
    default: str = ""
    choices: tuple[str, ...] = ()
    optional: bool = False


@dataclass
class Report:
    title: str
    columns: tuple[str, ...]
    rows: list[dict[str, Any]]
    metrics: dict[str, int | str] = field(default_factory=dict)
    chart: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    edges: list[tuple[str, str, str]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_dict(self):
        return {"schema": "clutch-report/v1", "title": self.title,
                "columns": list(self.columns), "rows": self.rows,
                "metrics": self.metrics, "chart": self.chart,
                "notes": self.notes, "edges": self.edges, "metadata": self.metadata}


@dataclass(frozen=True)
class Operation:
    name: str
    description: str
    fields: tuple[Field, ...]
    run: Callable[[dict[str, Any]], Report]


def strict_json(raw: str):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("Duplicate JSON key")
            result[k] = v
        return result
    def number(x):
        n = float(x)
        if not math.isfinite(n):
            raise ValueError("Non-finite JSON number")
        return n
    def bad(_):
        raise ValueError("Nonstandard JSON constant")
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_float=number, parse_constant=bad)
    except (RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid or excessively nested JSON") from exc


def read_local(path, maximum=16 * 1024 * 1024):
    p = Path(path).expanduser()
    if p.is_symlink() or not p.is_file():
        raise ValueError("Select a regular local file, not a symbolic link")
    with p.open("rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("Expected a regular file")
        data = f.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError(f"Input exceeds {maximum:,} bytes")
    return data


def checked_text(value, name, maximum=300, allow_empty=False):
    if not isinstance(value, str) or len(value) > maximum or (not allow_empty and not value.strip()):
        raise ValueError(f"Invalid {name} (maximum {maximum} characters)")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"Invalid control character in {name}")
    return value.strip()


def csv_records(path, required, max_rows=10000, max_bytes=8 * 1024 * 1024):
    text = read_local(path, max_bytes).decode("utf-8-sig", errors="strict")
    dr = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    names = dr.fieldnames or []
    if len(names) != len(set(names)) or not set(required).issubset(names):
        raise ValueError("CSV requires unique column names: " + ", ".join(required))
    rows = []
    for number, row in enumerate(dr, 2):
        if len(rows) >= max_rows:
            raise ValueError(f"CSV exceeds {max_rows:,} records")
        if None in row or any(v is None for v in row.values()):
            raise ValueError(f"CSV row {number} has an unexpected number of fields")
        rows.append(row)
    return rows


def export_report(path, report, kind="json"):
    """Never overwrite evidence or follow a destination link; clean failed writes."""
    if kind == "csv":
        buf = io.StringIO(newline="")
        writer = csv.DictWriter(buf, fieldnames=report.columns, extrasaction="ignore")
        writer.writeheader()
        for row in report.rows:
            safe = {}
            for k in report.columns:
                v = row.get(k, "")
                if isinstance(v, (dict, list, tuple)):
                    v = json.dumps(v, ensure_ascii=False)
                if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
                    v = "'" + v
                safe[k] = v
            writer.writerow(safe)
        data = buf.getvalue()
    elif kind == "json":
        data = json.dumps(report.as_dict(), ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    else:
        raise ValueError("Unsupported report format")
    p = Path(path)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        p.unlink(missing_ok=True)
        raise
