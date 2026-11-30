"""Safe rendering of untrusted record text into exports (M7, threat model T17). Pure.

* **Markdown:** `md_text` escapes inline formatting, links, images, raw HTML and table pipes,
  collapses newlines so a value can never start a new block, and escapes a leading block
  marker. It is the same rule as APIShield's reports.
* **CSV:** `csv_cell` neutralises spreadsheet formulas. A cell that starts with `=`, `+`, `-`,
  `@`, a tab or a carriage return is prefixed with `'`, so a spreadsheet shows it as text
  instead of evaluating it. `csv_document` writes every cell quoted, with CRLF line endings.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable, Sequence

_MD_INLINE = re.compile(r"([\\`*_\[\]|~])")
_MD_BLOCK_START = re.compile(r"^(\s*)([#+>-]|\d+[.)])")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def md_text(value: object) -> str:
    """Escape untrusted text for inline Markdown: no formatting, links or raw HTML."""
    text = "" if value is None else str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = " ".join(_MD_INLINE.sub(r"\\\1", text).split())
    return _MD_BLOCK_START.sub(lambda m: m.group(1) + "\\" + m.group(2), text, count=1)


def md_table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    """A Markdown table whose every cell is escaped (headers are fixed strings)."""
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out.extend("| " + " | ".join(md_text(cell) for cell in row) + " |" for row in rows)
    return out


def csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_START):
        return "'" + text
    return text


def csv_document(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow([csv_cell(h) for h in headers])
    for row in rows:
        writer.writerow([csv_cell(cell) for cell in row])
    return buffer.getvalue()
