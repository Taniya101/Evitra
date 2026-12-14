"""Display helpers: grouped hashes and file sizes."""
import pytest

from app.formatting import bytesize, hexwrap


def test_hexwrap_groups_valid_hex_only():
    h = "ab" * 32
    out = str(hexwrap(h))
    assert out.replace("<wbr>", "") == f'<span class="hexwrap">{h}</span>'
    assert out.count("<wbr>") == 7
    assert hexwrap(None) == "" and hexwrap("") == ""
    # anything that is not plain hex comes back as a plain string, which Jinja escapes
    attack = "<script>alert(1)</script>"
    assert hexwrap(attack) == attack and not hasattr(hexwrap(attack), "__html__")


@pytest.mark.parametrize("n, short, exact", [
    (None, "—", "—"), (0, "0 bytes", "0 bytes"), (1, "1 byte", "1 byte"), (364, "364 bytes", "364 bytes"),
    (16658, "16.7 kB", "16.7 kB (16,658 bytes)"), (5_250_000, "5.2 MB", "5.2 MB (5,250,000 bytes)"),
])
def test_bytesize(n, short, exact):
    assert bytesize(n) == short
    assert bytesize(n, exact=True) == exact


def test_hexwrap_renders_in_templates(app):
    with app.test_request_context():
        from flask import render_template_string
        assert "<wbr>" in render_template_string("{{ h | hexwrap }}", h="0" * 64)
        assert "&lt;b&gt;" in render_template_string("{{ h | hexwrap }}", h="<b>")
