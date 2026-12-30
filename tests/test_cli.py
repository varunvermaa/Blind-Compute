import re
from io import StringIO

import pytest

from blind_compute import cli
from blind_compute.crypto import MAX_INTEGER


def test_calculator_session(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    inputs = StringIO(" 1 \n 73 \n+7\n2\n-10\n5\n3\n256\n256\n0\n1\n")
    monkeypatch.setattr("sys.stdin", inputs)
    cli.main()
    assert inputs.readline() == "1\n"

    output = capsys.readouterr().out
    assert re.findall(r"Decrypted result\s+(-?\d+)", output) == ["80", "-15", "-1"]
    assert output.count("PASSED") == 3
    assert output.count("Wraparound") == 1
    assert re.search(r"Ordinary result\s+65536", output)
    assert re.search(r"Expected \(signed\)\s+-1", output)
    for label in ("Context setup", "Key generation"):
        assert len(re.findall(rf"{label}\s+\d+\.\d+ ms", output)) == 1
    for label in ("Encryption", "Evaluation", "Decryption", "Total"):
        assert len(re.findall(rf"{label}\s+\d+\.\d+ ms", output)) == 3


def test_invalid_input_reprompts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    inputs = StringIO(f"\n9\n3\n\nabc\n-10\n1.5\n{MAX_INTEGER + 1}\n5\n0\n")
    monkeypatch.setattr("sys.stdin", inputs)
    cli.main()
    output = capsys.readouterr().out
    assert output.count("Invalid selection") == 2
    assert output.count("Enter an integer") == 3
    assert "Expected an integer between" in output
    assert re.search(r"Decrypted result\s+-50", output)
    assert output.count("PASSED") == 1


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, EOFError])
def test_interrupted_input(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    interrupt: type[BaseException],
) -> None:
    def stop(prompt: str) -> str:
        raise interrupt

    monkeypatch.setattr("builtins.input", stop)
    cli.main()
    assert "Verification" not in capsys.readouterr().out


def test_verification_rejects_wrong_result(capsys: pytest.CaptureFixture[str]) -> None:
    cli._show_result("Multiplication", 256 * 256, 0)
    assert "FAILED" in capsys.readouterr().out
