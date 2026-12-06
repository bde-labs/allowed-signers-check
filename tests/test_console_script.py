"""Smoke test for the packaged console script."""
import importlib
import inspect
import io
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

COMMAND = "allowed-signers-check"
SPEC = "allowed_signers_check.__main__:main_cli"
ROOT = Path(__file__).resolve().parents[1]


def project_scripts(path: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    in_scripts = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            in_scripts = line == "[project.scripts]"
            continue
        if not in_scripts or not line or line.startswith("#"):
            continue
        script_name, value = line.split("=", 1)
        found[script_name.strip()] = value.strip().strip("\"'")
    return found


def invoke(func, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    saved = sys.argv
    sys.argv = list(argv)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = func()
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
    finally:
        sys.argv = saved
    return code, out.getvalue(), err.getvalue()


class ConsoleScriptTest(unittest.TestCase):
    def test_packaged_command_runs_samples(self) -> None:
        self.assertEqual(project_scripts(ROOT / "pyproject.toml"), {COMMAND: SPEC})
        mod_name, fn_name = SPEC.split(":")
        func = getattr(importlib.import_module(mod_name), fn_name)
        required = [
            p for p in inspect.signature(func).parameters.values()
            if p.default is inspect.Parameter.empty
            and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        self.assertEqual(required, [])
        code, out, err = invoke(
            func,
            [COMMAND, str(ROOT / "samples/clean.allowed_signers"), "--at", "202612011230Z"],
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        warn_code, warn_out, _ = invoke(
            func,
            [COMMAND, str(ROOT / "samples/warnings.allowed_signers"), "--at", "20261205000000Z"],
        )
        self.assertEqual(warn_code, 1)
        self.assertIn("uppercase-principal", warn_out)
        bad_code, _, bad_err = invoke(func, [COMMAND, "--bogus"])
        self.assertEqual(bad_code, 2)
        self.assertIn("error:", bad_err)


if __name__ == "__main__":
    unittest.main()
