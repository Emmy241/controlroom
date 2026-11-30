"""Safe rendering for exports (threat model T17): Markdown escaping and CSV formula
neutralisation. Pure domain, no database."""

from __future__ import annotations

import csv
import io

import pytest

from app.domain.rendering import csv_cell, csv_document, md_table, md_text


@pytest.mark.parametrize(
    ("raw", "escaped"),
    [
        ("plain words", "plain words"),
        ("[click](https://evil.example)", "\\[click\\](https://evil.example)"),
        ("![img](x)", "!\\[img\\](x)"),
        ("<script>alert(1)</script>", "&lt;script&gt;alert(1)&lt;/script&gt;"),
        ("a | b", "a \\| b"),
        ("*bold* _it_ `code` ~strike~", "\\*bold\\* \\_it\\_ \\`code\\` \\~strike\\~"),
        ("# heading", "\\# heading"),
        ("- item", "\\- item"),
        ("> quote", "&gt; quote"),  # an entity cannot start a block quote
        ("1. first", "\\1. first"),  # cannot start an ordered list
        ("line one\n# two", "line one # two"),  # newlines collapse: no new block
        ("back\\slash", "back\\\\slash"),
        (None, ""),
    ],
)
def test_md_text(raw: object, escaped: str) -> None:
    assert md_text(raw) == escaped


def test_md_text_never_leaves_raw_html_or_links() -> None:
    hostile = "x\n<img src=x onerror=alert(1)>\n[a](javascript:alert(1))\n| col |"
    out = md_text(hostile)
    assert "<" not in out and ">" not in out
    assert "\n" not in out
    assert "](" not in out.replace("\\](", "")


def test_md_table_escapes_every_cell() -> None:
    lines = md_table(["A", "B"], [("x|y", "<b>")])
    assert lines[:2] == ["| A | B |", "|---|---|"]
    assert lines[2] == "| x\\|y | &lt;b&gt; |"


@pytest.mark.parametrize(
    ("raw", "safe"),
    [
        ('=HYPERLINK("http://evil")', '\'=HYPERLINK("http://evil")'),
        ("+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("\t=1", "'\t=1"),
        ("\r=1", "'\r=1"),
        ("safe = text", "safe = text"),
        ("2026-11-30", "2026-11-30"),
        (42, "42"),
        (None, ""),
    ],
)
def test_csv_cell(raw: object, safe: str) -> None:
    assert csv_cell(raw) == safe


def test_csv_document_quotes_every_cell_and_neutralises_formulas() -> None:
    text = csv_document(["ref", "title"], [["RSK-001", "=1+1"], ["RSK-002", 'say "hi", ok']])
    assert text.splitlines()[0] == '"ref","title"'
    assert "\r\n" in text
    rows = list(csv.reader(io.StringIO(text)))
    assert rows == [["ref", "title"], ["RSK-001", "'=1+1"], ["RSK-002", 'say "hi", ok']]
