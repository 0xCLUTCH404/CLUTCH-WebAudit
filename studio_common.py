"""Small, dependency-free contract for structured local analysis reports."""
from dataclasses import dataclass, field
import csv
import io
from html import escape
from datetime import datetime, timezone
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


HTML_ROW_LIMIT = 2000

def html_report(report):
    """Printable, self-contained, inert presentation. Machine-readable exports stay lossless."""
    def e(value):
        if value is None:
            return "—"
        if isinstance(value, (dict, list, tuple)):
            value = json.dumps(value, ensure_ascii=False, allow_nan=False)
        return escape(str(value), quote=True)

    def table(headers, rows, title, caption):
        head = "".join(f'<th scope="col">{e(c)}</th>' for c in headers)
        body = "".join("<tr>" + "".join(f"<td>{e(v)}</td>" for v in row) + "</tr>" for row in rows)
        return (f'<section><h2>{e(title)}</h2><p>{e(caption)}</p><div class="scroll">'
                f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div></section>")

    cards = "".join(f'<div class="metric"><dt>{e(k)}</dt><dd>{e(v)}</dd></div>'
                    for k, v in report.metrics.items())
    notes = "".join(f"<li>{e(n)}</li>" for n in report.notes)
    summary = table(("Category", "Count"), list(report.chart.items()), "Distribution", "Counts as reported by the selected analysis.") if report.chart else ""
    rows = report.rows[:HTML_ROW_LIMIT]
    result = table(report.columns, ([row.get(c, "") for c in report.columns] for row in rows),
                   "Analysis results", f"{len(rows):,} of {len(report.rows):,} available result rows shown. Use JSON or CSV for all available rows.")
    relationships = table(("Source", "Target", "Relationship"), report.edges[:HTML_ROW_LIMIT], "Documented relationships",
                          f"{min(len(report.edges), HTML_ROW_LIMIT):,} of {len(report.edges):,} available links shown.") if report.edges else ""
    metadata = table(("Property", "Value"), list(report.metadata.items()), "Result metadata", "Review limits and completeness indicators.") if report.metadata else ""
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>CLUTCH — {e(report.title)}</title>
<style>
:root {{color-scheme:dark;--bg:#09090b;--panel:#18181c;--text:#f6f6f8;--muted:#b4b4bf;--line:#39393f;--red:#ff4d65}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}}main{{max-width:1280px;margin:auto;padding:36px 22px 48px}}header{{border-top:5px solid var(--red);padding:24px 0;border-bottom:1px solid var(--line)}}.brand{{color:var(--red);font-weight:850;letter-spacing:.13em}}h1{{font-size:clamp(28px,4vw,48px);line-height:1.12;margin:14px 0}}h2{{font-size:21px;margin:0 0 8px}}p,li{{overflow-wrap:anywhere}}.stamp,section>p,footer{{color:var(--muted)}}section{{margin-top:30px}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;padding:0}}.metric{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px}}dt{{color:var(--muted);font-size:13px}}dd{{margin:6px 0 0;font-size:26px;font-weight:750;overflow-wrap:anywhere}}.scroll{{overflow-x:auto;border:1px solid var(--line);border-radius:7px}}table{{border-collapse:collapse;width:100%;text-align:left}}th,td{{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere;white-space:pre-wrap}}th{{background:var(--panel);font-weight:700}}tbody tr:nth-child(even){{background:var(--panel)}}footer{{margin-top:35px;border-top:1px solid var(--line);padding-top:16px}}
@media print{{:root{{color-scheme:light;--bg:white;--panel:#f3f3f3;--text:#17171b;--line:#ccc;--muted:#454545;--red:#a90024}}main{{padding:0;max-width:none}}header{{padding:12px 0}}.scroll{{overflow:visible}}thead{{display:table-header-group}}tr,.metric{{break-inside:avoid}}table{{font-size:10px}}th,td{{padding:5px 7px}}section{{margin-top:18px}}}}
</style></head>
<body><main><header><div class="brand">CLUTCH STUDIO</div><h1>{e(report.title)}</h1><p class="stamp">Exported UTC · {e(stamp)} · Local analysis preview</p></header>
<section><h2>Overview</h2><dl class="metrics">{cards}</dl></section>
<section><h2>Interpretation and limitations</h2><ul>{notes or "<li>No annotation supplied. Interpret evidence in context.</li>"}</ul></section>
{summary}{metadata}{result}{relationships}
<footer>Review sensitive information and the source evidence before sharing. This report is not an independent security certification.</footer></main></body></html>"""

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
    elif kind == "html":
        data = html_report(report)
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
