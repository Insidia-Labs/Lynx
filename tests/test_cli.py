import runpy
import subprocess
import sys
from pathlib import Path

import pytest

from lynx import __version__
from lynx.cli import main
from lynx.enums import ExitCode


def test_version_flag_prints_the_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])

    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"lynx {__version__}"


def test_no_arguments_prints_help_and_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: lynx" in capsys.readouterr().out


def test_module_entry_point_runs_the_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["lynx", "--version"])

    with pytest.raises(SystemExit) as exit_info:
        runpy.run_module("lynx", run_name="__main__")

    assert exit_info.value.code == 0


def test_the_process_exits_with_the_exit_code_number(tmp_path: Path) -> None:
    run = subprocess.run(  # noqa: S603 - a fixed command running this checkout's Lynx
        [sys.executable, "-m", "lynx", "scan", str(tmp_path / "missing")],
        capture_output=True,
        text=True,
        check=False,
    )

    assert run.returncode == ExitCode.EXIT_NOT_FINISHED
    assert "ExitCode" not in run.stderr
