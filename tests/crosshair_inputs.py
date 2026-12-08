"""Generate fresh concrete inputs for a public function with literal-valued arguments."""

import ast
import inspect
import subprocess
import sys
from pathlib import Path


def _run_cover(targets: list[str], *, output_format: str, seconds: int, timeout: int) -> str:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "crosshair",
            "cover",
            f"--example_output_format={output_format}",
            "--coverage_type=path",
            f"--per_condition_timeout={seconds}",
            *targets,
        ],
        cwd=Path(__file__).resolve().parents[1],
        stdout=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=True,
    )
    # Leave stderr attached so pytest captures the tool diagnostic on failures and timeouts.
    if not result.stdout.strip():
        raise RuntimeError(f"CrossHair produced no examples for {', '.join(targets)}")
    return result.stdout


def crosshair_inputs(function, *, seconds=5):
    """Run in the project's verification environment, with crosshair installed.

    Returns dictionaries for ordinary keyword-callable functions. The caller
    checks the public contract, including any expected exceptional outcomes.
    Configuration and unsupported-output errors propagate as tool errors.
    """
    target = f"{function.__module__}.{function.__qualname__}"
    output = _run_cover([target], output_format="arg_dictionary", seconds=seconds, timeout=60 + 5 * seconds)
    inputs = []
    signature = inspect.signature(function)
    for line in output.splitlines():
        try:
            arguments = ast.literal_eval(line)
            if not isinstance(arguments, dict):
                raise TypeError("expected a dictionary")
            signature.bind(**arguments)
        except (ValueError, SyntaxError, TypeError) as exc:
            raise RuntimeError(f"Unsupported CrossHair example for {target}: {line}") from exc
        inputs.append(arguments)
    return inputs


def crosshair_text_inputs(module: str, projections) -> dict[str, list[str]]:
    """Explore each single-text-argument target for five seconds in the same subprocess."""
    output = _run_cover(
        [f"{module}.{name}" for name in projections],
        output_format="eval_expression",
        seconds=5,
        timeout=60 + 10 * len(projections),
    )
    grouped = {name: [] for name in projections}
    for line in output.splitlines():
        call = ast.parse(line, mode="eval").body
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or call.func.id not in grouped:
            raise ValueError(f"Unexpected CrossHair call: {line}")
        if len(call.args) != 1 or call.keywords:
            raise ValueError(f"Expected a single text argument: {line}")
        value = ast.literal_eval(call.args[0])
        if not isinstance(value, str):
            raise ValueError(f"Expected a literal text argument: {line}")
        grouped[call.func.id].append(value)
    missing = [name for name, inputs in grouped.items() if not inputs]
    if missing:
        raise RuntimeError(f"CrossHair produced no examples for {missing}")
    return grouped
