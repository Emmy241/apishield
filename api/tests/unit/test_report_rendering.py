from __future__ import annotations

import pytest
from markdown_it import MarkdownIt

from app.services.reports import _scrub, md_code_block, md_text

RENDERER = MarkdownIt("commonmark", {"html": True}).enable("table")


@pytest.mark.parametrize(
    ("raw", "must_not_contain"),
    [
        ("[click](javascript:alert(1))", "](javascript"),
        ("<script>alert(1)</script>", "<script>"),
        ("<img src=x onerror=alert(1)>", "<img"),
        ("![x](http://evil.example/t.png)", "!["),
        ("a | b", "a | b"),  # would split a table cell
        ("**bold** _it_ `code`", "**bold**"),
        ("line1\n# Injected heading\n- item", "\n"),
    ],
)
def test_md_text_neutralises_markdown_and_html(raw: str, must_not_contain: str) -> None:
    out = md_text(raw)
    rendered = RENDERER.render(out)
    # The property that matters: rendered by a CommonMark engine with raw HTML enabled, the
    # value produces no link, image, script, heading, list or table structure.
    for tag in ("<a ", "<img", "<script", "<h1", "<ul", "<ol", "<table", "<strong", "<em"):
        assert tag not in rendered, (raw, rendered)
    assert must_not_contain not in out or must_not_contain == "](javascript"


def test_md_text_keeps_content_readable() -> None:
    assert md_text("GET /orders/{order_id}") == "GET /orders/{order\\_id}"
    assert md_text("Object-level authorization bypass.") == "Object-level authorization bypass."
    assert md_text(None) == ""


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("# heading", "\\# heading"),
        ("- item", "\\- item"),
        ("+ item", "\\+ item"),
        ("1. item", "\\1. item"),
        ("> quote", "&gt; quote"),  # HTML-escaped, so not a blockquote
    ],
)
def test_md_text_escapes_block_markers_at_start(raw: str, expected: str) -> None:
    assert md_text(raw) == expected


def test_code_fence_cannot_be_closed_by_content() -> None:
    content = "before\n```\n# not a heading\n````\nafter"
    block = md_code_block(content)
    fence = block.split("\n", 1)[0]
    assert len(fence) == 5  # longer than the longest backtick run (4)
    assert block.endswith("\n" + fence)
    assert block.count(fence) == 2


def test_scrub_redacts_strings_recursively() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"  # gitleaks:allow (fake)
    data = {"a": [f"token {jwt}", {"b": "Authorization: Bearer abc.def"}], "n": 3}
    out = _scrub(data)
    assert jwt not in str(out) and "abc.def" not in str(out)
    assert out["n"] == 3
