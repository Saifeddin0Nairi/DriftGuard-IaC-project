"""The evidence tool must hide private values and notice any changed file."""
import evidence
import pytest


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "FOLDER", tmp_path)
    monkeypatch.setattr(evidence, "INDEX", tmp_path / "INDEX.md")
    fields = {"phase": 1, "proves": "x", "command": "driftguard scan", "started": "now", "seconds": 1, "exit code": 0}
    evidence.write_log("01_test", fields, "PASSED")
    (tmp_path / "01_test.png").write_bytes(b"image")
    evidence.build_index()
    return tmp_path


def test_private_values_are_hidden(monkeypatch):
    monkeypatch.setenv("USERNAME", "Some Person")
    monkeypatch.setenv("SOME_API_KEY", "abcdefghijklmnop")
    text = evidence.hide(r"C:\Users\some person\x C:\Users\SOMEPE~1\y key=abcdefghijklmnop AKIA" + "Q" * 16)
    assert "erson" not in text and "SOMEPE" not in text and "abcdef" not in text and "QQQQ" not in text


def test_a_correct_folder_passes(folder):
    assert evidence.verify() == []


@pytest.mark.parametrize("name", ["01_test.png", "01_test.log"])
def test_a_changed_or_missing_file_is_found(folder, name):
    (folder / name).write_bytes(b"edited by hand")
    assert "wrong SHA-256" in evidence.verify()[0]
    (folder / name).unlink()
    assert "missing" in evidence.verify()[0]


def test_a_file_outside_the_index_is_found(folder):
    (folder / "99_extra.png").write_bytes(b"x")
    assert evidence.verify() == ["99_extra.png: not in the index"]


def test_long_output_is_split():
    pages = evidence.split_output("command", "\n".join(str(n) for n in range(100)))
    assert len(pages) == 3 and sum(map(len, pages)) == 100
