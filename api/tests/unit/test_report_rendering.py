from __future__ import annotations

import pytest

from app.services.reports import _scrub, md_code_block, md_text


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
    assert must_not_contain not in out


def test_md_text_keeps_content_readable() -> None:
    assert md_text("GET /orders/{order_id}") == "GET /orders/\\{order\\_id\\}"
    assert md_text(None) == ""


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
