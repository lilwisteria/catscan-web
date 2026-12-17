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


def _link(link, target, is_dir=False):
    try:
        link.symlink_to(target, target_is_directory=is_dir)
    except OSError:  # Windows needs developer mode or admin rights for symlinks
        pytest.skip("symbolic links are not available on this computer")


def _digest_guard(monkeypatch):
    """Fail the test if any file is hashed (that is, read) at all."""
    def boom(path):
        raise AssertionError(f"read {path}")
    monkeypatch.setattr("catscan.reporting.integrity.file_digest", boom)


@pytest.mark.parametrize("is_dir", [False, True])
def test_link_out_of_the_folder_is_rejected_and_never_read(folder, tmp_path, monkeypatch, is_dir):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    seal(folder)
    _link(folder / "link", outside if is_dir else outside / "secret.txt", is_dir)
    _digest_guard(monkeypatch)
    with pytest.raises(IntegrityError, match="link rejected"):
        verify(folder)
    with pytest.raises(IntegrityError, match="link rejected"):
        seal(folder)


def test_link_inside_the_folder_is_rejected_too(folder):
    _link(folder / "copy.txt", folder / "a.txt")
    with pytest.raises(IntegrityError, match="link rejected"):
        seal(folder)


def test_linked_manifest_cannot_overwrite_an_outside_file(folder, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    _link(folder / "SHA256SUMS.txt", outside)
    with pytest.raises(IntegrityError, match="link rejected"):
        seal(folder)
    assert outside.read_text(encoding="utf-8") == "keep me"


def test_path_that_resolves_outside_is_rejected_without_a_symlink(folder, tmp_path, monkeypatch):
    """Windows junctions are not symlinks; simulated here so the rule is tested everywhere."""
    real = type(folder).resolve
    monkeypatch.setattr(type(folder), "resolve", lambda self, *a, **k:
                        real(tmp_path / "elsewhere.txt") if self.name == "a.txt" else real(self, *a, **k))
    with pytest.raises(IntegrityError, match="link rejected"):
        seal(folder)


def test_duplicate_manifest_entry_rejected(folder):
    out, _ = seal(folder)
    with out.open("a", encoding="utf-8") as f:
        f.write("0" * 64 + "  a.txt\n")
    with pytest.raises(IntegrityError, match="duplicate"):
        verify(folder)
