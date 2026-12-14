"""Evidence manifest: seal / verify, no network."""

from __future__ import annotations

import pytest

from catscan.cli import main
from catscan.reporting.integrity import IntegrityError, file_digest, parse_sums, seal, verify


@pytest.fixture
def folder(tmp_path):
    d = tmp_path / "evidence"
    d.mkdir()
    (d / "a.txt").write_text("hello\n", encoding="utf-8", newline="\n")
    (d / "b.json").write_text('{"x": 1}\n', encoding="utf-8", newline="\n")
    (d / "sub").mkdir()
    (d / "sub" / "c.pdf").write_bytes(b"%PDF-binary\x00\x01")
    return d


def test_seal_then_verify_passes(folder):
    out, count = seal(folder)
    assert count == 3 and out.name == "SHA256SUMS.txt"
    assert verify(folder).passed


def test_manifest_uses_sha256sum_format_and_skips_itself(folder):
    out, _ = seal(folder)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert all(len(l.split("  ")[0]) == 64 for l in lines)
    assert not any("SHA256SUMS" in l for l in lines)
    assert any(l.endswith("  sub/c.pdf") for l in lines)


def test_modified_file_is_detected(folder):
    seal(folder)
    (folder / "a.txt").write_text("hello!\n", encoding="utf-8", newline="\n")
    res = verify(folder)
    assert res.modified == ["a.txt"] and not res.passed


def test_missing_file_is_detected(folder):
    seal(folder)
    (folder / "b.json").unlink()
    assert verify(folder).missing == ["b.json"]


def test_new_file_is_detected(folder):
    seal(folder)
    (folder / "extra.txt").write_text("new", encoding="utf-8")
    res = verify(folder)
    assert res.new == ["extra.txt"] and not res.passed


def test_binary_change_is_detected(folder):
    seal(folder)
    (folder / "sub" / "c.pdf").write_bytes(b"%PDF-binary\x00\x02")
    assert verify(folder).modified == ["sub/c.pdf"]


def test_crlf_checkout_does_not_break_text_files(folder):
    seal(folder)
    (folder / "a.txt").write_bytes(b"hello\r\n")  # what Git on Windows may write
    assert verify(folder).passed


def test_crlf_normalisation_does_not_apply_to_binary(tmp_path):
    a, b = tmp_path / "a.bin", tmp_path / "b.bin"
    a.write_bytes(b"x\r\ny")
    b.write_bytes(b"x\ny")
    assert file_digest(a) != file_digest(b)


@pytest.mark.parametrize("bad", [
    "0" * 64 + "  ../secret.txt",
    "0" * 64 + "  /etc/passwd",
    "0" * 64 + "  C:\\Windows\\win.ini",
    "0" * 64 + "  sub\\x.txt",
])
def test_unsafe_manifest_paths_rejected(tmp_path, bad):
    m = tmp_path / "SHA256SUMS.txt"
    m.write_text(bad + "\n", encoding="utf-8")
    with pytest.raises(IntegrityError):
        parse_sums(m)


def test_malformed_manifest_rejected(tmp_path):
    m = tmp_path / "SHA256SUMS.txt"
    m.write_text("not a hash line\n", encoding="utf-8")
    with pytest.raises(IntegrityError):
        parse_sums(m)


def test_missing_manifest_rejected(folder):
    with pytest.raises(IntegrityError):
        verify(folder)


def test_cli_seal_verify_exit_codes(folder, capsys):
    assert main(["seal", "--dir", str(folder)]) == 0
    assert main(["verify", "--dir", str(folder)]) == 0
    (folder / "a.txt").write_text("tampered", encoding="utf-8")
    assert main(["verify", "--dir", str(folder)]) == 4
    assert "MODIFIED" in capsys.readouterr().out


def test_cli_verify_without_manifest_exit_code_3(folder):
    assert main(["verify", "--dir", str(folder)]) == 3
