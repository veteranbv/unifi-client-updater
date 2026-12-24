#!/usr/bin/env python3
"""Stdlib-only runner for TLA+ formal specifications under formal/tla/.

Discovers paired ``<Spec>.tla`` and ``<Spec>.cfg`` files, runs TLC in an
isolated temporary directory so no ``states/`` or ``*_TTrace_*.tla`` artifacts
can touch the repository working tree, and fails closed on missing specs,
JAR digest mismatches, non-zero exit codes, or missing completion banners.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

SUCCESS_BANNER = "Model checking completed. No error has been found."
COVERAGE_HEADER_PREFIX = "The coverage statistics at "
COVERAGE_END_MARKER = "End of statistics."
# TLC prints this footer instead, wrapped over two lines, once a run passes 300 seconds.
COVERAGE_LONG_RUN_END_PREFIX = "End of statistics ("
DEFAULT_TIMEOUT_SECONDS = 120
DEFAULT_WORKERS = "auto"

_VERSION_RE = re.compile(r"Version\s+([^\s\r\n]+)")
_STATES_RE = re.compile(
    r"(\d+(?:,\d+)*)\s+states generated,\s+(\d+(?:,\d+)*)\s+distinct states found"
    r"(?:,\s+(\d+(?:,\d+)*)\s+states left on queue)?\."
)
_DEPTH_RE = re.compile(r"The depth of the complete state graph search is\s+(\d+(?:,\d+)*)\.")
_COVERAGE_ACTION_RE = re.compile(
    r"^<(\S+)\s+line\s+(\d+),\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+"
    r"of\s+module\s+([^\s>(]+)(?:\s+\([^)]*\))?>:\s*(\d+(?:,\d+)*):(\d+(?:,\d+)*)\s*$"
)


@dataclass(frozen=True)
class TlcCapabilities:
    version: str
    supports_no_generate_spec_te: bool


@dataclass(frozen=True)
class ActionCoverage:
    name: str
    module: str
    line: int
    distinct: int
    total: int


@dataclass(frozen=True)
class SpecResult:
    spec: str
    config: str
    passed: bool
    returncode: int
    states_generated: int | None
    distinct_states: int | None
    depth: int | None
    elapsed_seconds: float
    error: str | None = None
    actions: tuple[ActionCoverage, ...] | None = None
    dead_actions: tuple[str, ...] | None = None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def find_tla2tools_jar(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit.resolve() if explicit.is_file() else None
    env_jar = os.environ.get("TLA2TOOLS_JAR", "").strip()
    if env_jar:
        candidate = Path(env_jar)
        return candidate.resolve() if candidate.is_file() else None
    candidates = (
        Path("/usr/local/share/tlaplus/tla2tools.jar"),
        Path("/opt/homebrew/share/tlaplus/tla2tools.jar"),
        Path.home() / ".local" / "share" / "tlaplus" / "tla2tools.jar",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def find_java_bin(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit.resolve() if explicit.is_file() and os.access(explicit, os.X_OK) else None
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        candidate = Path(java_home) / "bin" / "java"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.resolve()
    on_path = shutil.which("java")
    if on_path:
        return Path(on_path).resolve()
    fallbacks = (
        Path.home() / ".sdkman" / "candidates" / "java" / "current" / "bin" / "java",
        Path("/opt/homebrew/opt/openjdk/bin/java"),
    )
    for candidate in fallbacks:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.resolve()
    return None


def probe_tlc_capabilities(java_bin: Path, jar_path: Path, timeout: int = 30) -> TlcCapabilities:
    proc = subprocess.run(
        [str(java_bin), "-cp", str(jar_path), "tlc2.TLC", "-h"],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    combined = f"{proc.stdout}\n{proc.stderr}"
    version_match = _VERSION_RE.search(combined)
    version = version_match.group(1) if version_match else "unknown"
    supports_no_te = "-noGenerateSpecTE" in combined
    return TlcCapabilities(version=version, supports_no_generate_spec_te=supports_no_te)


def discover_specs(specs_dir: Path, requested: Sequence[str] = ()) -> list[tuple[Path, Path]]:
    if not specs_dir.is_dir():
        raise ValueError(f"Specs directory does not exist: {specs_dir}")
    all_tla = sorted(specs_dir.glob("*.tla"))
    by_stem = {path.stem: path for path in all_tla}

    if not requested:
        orphan_cfgs = sorted(
            cfg.name for cfg in specs_dir.glob("*.cfg") if cfg.stem not in by_stem
        )
        if orphan_cfgs:
            raise ValueError(
                f"Orphan .cfg file(s) without matching .tla in {specs_dir}: "
                + ", ".join(orphan_cfgs)
            )

    if requested:
        selected_stems: list[str] = []
        for item in requested:
            stem = Path(item).stem if item.endswith(".tla") else item
            if stem not in by_stem:
                raise ValueError(f"Requested TLA+ spec not found in {specs_dir}: {item}")
            if stem not in selected_stems:
                selected_stems.append(stem)
        tla_paths = [by_stem[stem] for stem in selected_stems]
    else:
        tla_paths = all_tla

    if not tla_paths:
        raise ValueError(f"No .tla specifications found in {specs_dir}")

    pairs: list[tuple[Path, Path]] = []
    for tla_path in tla_paths:
        cfg_path = tla_path.with_suffix(".cfg")
        if not cfg_path.is_file():
            raise ValueError(f"Missing matching .cfg file for {tla_path.name}: {cfg_path.name}")
        pairs.append((tla_path, cfg_path))
    return pairs


def parse_tlc_metrics(output: str) -> tuple[int | None, int | None, int | None]:
    states_generated: int | None = None
    distinct_states: int | None = None
    for match in _STATES_RE.finditer(output):
        states_generated = int(match.group(1).replace(",", ""))
        distinct_states = int(match.group(2).replace(",", ""))
    depth_match = _DEPTH_RE.search(output)
    depth = int(depth_match.group(1).replace(",", "")) if depth_match else None
    return states_generated, distinct_states, depth


def parse_tlc_coverage(
    output: str,
) -> tuple[bool, tuple[ActionCoverage, ...], tuple[str, ...]]:
    """Extract action-level coverage rows from the final TLC coverage block.

    Returns ``(complete, actions, dead_actions)`` where ``complete`` is True
    only when both ``The coverage statistics at ...`` and an ``End of statistics``
    footer appear, and ``dead_actions`` lists action names with zero total executions.
    """
    lines = output.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if SUCCESS_BANNER in line:
            # The final block comes below this line. The ones above are periodic snapshots.
            start_idx = None
        elif line.startswith(COVERAGE_HEADER_PREFIX):
            start_idx = idx + 1
    if start_idx is None:
        return False, (), ()

    actions: list[ActionCoverage] = []
    end_found = False
    for line in lines[start_idx:]:
        footer = line.strip()
        if footer == COVERAGE_END_MARKER or footer.startswith(COVERAGE_LONG_RUN_END_PREFIX):
            end_found = True
            break
        match = _COVERAGE_ACTION_RE.match(line)
        if match is None:
            continue
        name, line_no, module, distinct_str, total_str = match.groups()
        actions.append(
            ActionCoverage(
                name=name,
                module=module.strip(),
                line=int(line_no),
                distinct=int(distinct_str.replace(",", "")),
                total=int(total_str.replace(",", "")),
            )
        )

    dead_actions = tuple(action.name for action in actions if action.total == 0)
    return end_found, tuple(actions), dead_actions


def _summarize_failure(stdout: str, stderr: str, returncode: int) -> str:
    error_lines = [
        line.strip()
        for line in f"{stdout}\n{stderr}".splitlines()
        if any(
            token in line
            for token in (
                "Error:",
                "Invariant",
                "Deadlock",
                "Temporal",
                "Semantic errors",
                "Exception",
            )
        )
    ]
    if error_lines:
        return " | ".join(error_lines[:5])
    tail = [line.strip() for line in f"{stdout}\n{stderr}".splitlines() if line.strip()][-5:]
    if tail:
        return f"exit={returncode}: " + " | ".join(tail)
    return f"TLC exited with status {returncode} without reporting {SUCCESS_BANNER!r}"


def run_spec(
    *,
    java_bin: Path,
    jar_path: Path,
    specs_dir: Path,
    tla_path: Path,
    cfg_path: Path,
    capabilities: TlcCapabilities,
    workers: str,
    timeout: int,
    coverage: int | None = None,
    fail_on_dead_actions: bool = False,
) -> SpecResult:
    if coverage is not None and coverage <= 0:
        raise ValueError("--coverage must be a positive integer")
    if fail_on_dead_actions and coverage is None:
        raise ValueError("--fail-on-dead-actions requires --coverage")
    java_bin = java_bin.resolve()
    jar_path = jar_path.resolve()
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="unifi-tlc-") as temp_root_str:
        temp_root = Path(temp_root_str)
        work_dir = temp_root / "work"
        meta_dir = temp_root / "meta"
        work_dir.mkdir()
        meta_dir.mkdir()

        # Copy all sibling specs/configs into an isolated scratch directory so
        # local EXTENDS resolve and TLC can never dirty formal/tla/.
        for sibling in specs_dir.iterdir():
            if sibling.is_file() and sibling.suffix in {".tla", ".cfg"}:
                shutil.copy2(sibling, work_dir / sibling.name)

        cmd = [
            str(java_bin),
            "-XX:+UseParallelGC",
            "-cp",
            str(jar_path),
            "tlc2.TLC",
            "-cleanup",
        ]
        if capabilities.supports_no_generate_spec_te:
            cmd.append("-noGenerateSpecTE")
        cmd.extend(
            [
                "-metadir",
                str(meta_dir),
                "-workers",
                workers,
            ]
        )
        if coverage is not None:
            cmd.extend(["-coverage", str(coverage)])
        cmd.extend(
            [
                "-config",
                cfg_path.name,
                tla_path.name,
            ]
        )

        try:
            proc = subprocess.run(
                cmd,
                cwd=work_dir,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            elapsed = round(time.monotonic() - started, 3)
            return SpecResult(
                spec=tla_path.name,
                config=cfg_path.name,
                passed=False,
                returncode=124,
                states_generated=None,
                distinct_states=None,
                depth=None,
                elapsed_seconds=elapsed,
                error=f"TLC timed out after {timeout}s",
            )

    elapsed = round(time.monotonic() - started, 3)
    combined = f"{proc.stdout}\n{proc.stderr}"
    states_generated, distinct_states, depth = parse_tlc_metrics(combined)
    banner_present = SUCCESS_BANNER in combined
    passed = proc.returncode == 0 and banner_present
    error: str | None = None
    if not passed:
        if proc.returncode == 0 and not banner_present:
            error = f"Missing required TLC completion banner: {SUCCESS_BANNER!r}"
        else:
            error = _summarize_failure(proc.stdout, proc.stderr, proc.returncode)

    actions: tuple[ActionCoverage, ...] | None = None
    dead_actions: tuple[str, ...] | None = None
    if coverage is not None:
        cov_complete, parsed_actions, parsed_dead = parse_tlc_coverage(combined)
        if cov_complete:
            actions = parsed_actions
            dead_actions = parsed_dead
        if passed:
            if not cov_complete:
                passed = False
                error = "Missing or incomplete TLC coverage statistics output"
            elif not parsed_actions:
                passed = False
                error = "TLC coverage statistics reported zero actions"
            elif fail_on_dead_actions and parsed_dead:
                passed = False
                error = f"Dead actions never fired (0 executions): {', '.join(parsed_dead)}"

    return SpecResult(
        spec=tla_path.name,
        config=cfg_path.name,
        passed=passed,
        returncode=proc.returncode,
        states_generated=states_generated,
        distinct_states=distinct_states,
        depth=depth,
        elapsed_seconds=elapsed,
        error=error,
        actions=actions,
        dead_actions=dead_actions,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run TLC model checking on formal/tla specs.")
    parser.add_argument(
        "--specs-dir",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Directory containing paired .tla and .cfg specifications.",
    )
    parser.add_argument(
        "--spec",
        action="append",
        default=[],
        help="Specific spec stem or filename to check (repeatable).",
    )
    parser.add_argument(
        "--jar",
        type=Path,
        default=None,
        help="Path to tla2tools.jar (overrides TLA2TOOLS_JAR and standard locations).",
    )
    parser.add_argument(
        "--expected-sha256",
        default=None,
        help="Optional expected lowercase SHA-256 hex digest of tla2tools.jar.",
    )
    parser.add_argument(
        "--java",
        type=Path,
        default=None,
        help="Path to the java executable (overrides JAVA_HOME and PATH).",
    )
    parser.add_argument(
        "--workers",
        default=DEFAULT_WORKERS,
        help="TLC worker count passed to -workers (default: auto).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Per-spec timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--coverage",
        type=int,
        default=None,
        metavar="MINUTES",
        help="Collect TLC action coverage (-coverage MINUTES, positive integer).",
    )
    parser.add_argument(
        "--fail-on-dead-actions",
        action="store_true",
        help="Fail closed when --coverage reports any action with zero executions.",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit machine-readable JSON summary on stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.timeout <= 0:
        print("run_tlc.py: --timeout must be a positive integer", file=sys.stderr)
        return 2
    if args.coverage is not None and args.coverage <= 0:
        print("run_tlc.py: --coverage must be a positive integer", file=sys.stderr)
        return 2
    if args.fail_on_dead_actions and args.coverage is None:
        print("run_tlc.py: --fail-on-dead-actions requires --coverage", file=sys.stderr)
        return 2

    try:
        spec_pairs = discover_specs(args.specs_dir, args.spec)
    except ValueError as exc:
        print(f"run_tlc.py: {exc}", file=sys.stderr)
        return 2

    jar_path = find_tla2tools_jar(args.jar)
    if jar_path is None:
        print(
            "run_tlc.py: tla2tools.jar not found (pass --jar, set TLA2TOOLS_JAR, or install to "
            "/usr/local/share/tlaplus/tla2tools.jar)",
            file=sys.stderr,
        )
        return 2

    actual_sha256 = sha256_file(jar_path)
    if args.expected_sha256 is not None:
        expected = args.expected_sha256.strip().lower()
        if actual_sha256 != expected:
            print(
                f"run_tlc.py: tla2tools.jar SHA-256 mismatch: expected {expected}, "
                f"got {actual_sha256}",
                file=sys.stderr,
            )
            return 2

    java_bin = find_java_bin(args.java)
    if java_bin is None:
        print("run_tlc.py: java executable not found on JAVA_HOME or PATH", file=sys.stderr)
        return 2

    try:
        capabilities = probe_tlc_capabilities(java_bin, jar_path)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"run_tlc.py: failed to probe TLC capabilities: {exc}", file=sys.stderr)
        return 2

    results = [
        run_spec(
            java_bin=java_bin,
            jar_path=jar_path,
            specs_dir=args.specs_dir,
            tla_path=tla_path,
            cfg_path=cfg_path,
            capabilities=capabilities,
            workers=args.workers,
            timeout=args.timeout,
            coverage=args.coverage,
            fail_on_dead_actions=args.fail_on_dead_actions,
        )
        for tla_path, cfg_path in spec_pairs
    ]

    all_passed = all(result.passed for result in results)
    if args.json_output:
        payload = {
            "ok": all_passed,
            "tlc_version": capabilities.version,
            "supports_no_generate_spec_te": capabilities.supports_no_generate_spec_te,
            "coverage_minutes": args.coverage,
            "fail_on_dead_actions": args.fail_on_dead_actions,
            "jar": str(jar_path),
            "jar_sha256": actual_sha256,
            "specs": [asdict(result) for result in results],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            f"TLC {capabilities.version} "
            f"(noGenerateSpecTE={capabilities.supports_no_generate_spec_te}, "
            f"specs={len(results)})"
        )
        for result in results:
            status = "PASS" if result.passed else "FAIL"
            coverage_suffix = ""
            if result.actions is not None:
                dead_count = len(result.dead_actions) if result.dead_actions is not None else 0
                coverage_suffix = f" actions={len(result.actions)} dead={dead_count}"
            print(
                f"  [{status}] {result.spec}: "
                f"generated={result.states_generated} distinct={result.distinct_states} "
                f"depth={result.depth}{coverage_suffix} time={result.elapsed_seconds:.2f}s"
            )
            if result.error:
                print(f"         {result.error}", file=sys.stderr)

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
