# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Structured scan and redact calls on the ferret-scan binary.

One subprocess per call, so calls are thread-safe and each pays the binary's
start-up cost. Nothing here downloads: the binary must already be installed.

Defaults are safe for a library call: the built-in configuration only (no
config or suppression file is discovered from the environment), every
confidence level reported, pre-commit detection switched off, and matched
text never returned or put in an exception unless ``include_match_text=True``.
"""

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional, Tuple

from .cli import WRAPPER_FAILURE, FerretScanCLI

MAX_INPUT_BYTES = 100 * 1024 * 1024  # README-Stdin.md: the stdin path's documented ceiling
_DEFAULT_LABEL = "<stdin>"


class FerretScanError(Exception):
    """The binary or the wrapper failed. ``returncode`` is the binary's exit
    status (4 for a wrapper failure such as a missing binary, None for a
    timeout); ``stderr`` is its standard error. The message never carries
    stderr or matched text: read ``stderr`` deliberately."""

    def __init__(self, returncode, stderr="", message=None):
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(message or f"ferret-scan failed with exit status {returncode}")


class IncompleteScanError(FerretScanError):
    """Exit 3: the run did not fully examine its input, so findings may be
    missing. ``partial`` is the (possibly empty) ScanResult, or RedactResult from
    redact_text, so a caller opts in to using it."""

    def __init__(self, returncode, stderr, reason, partial):
        super().__init__(returncode, stderr, "ferret-scan did not fully examine its input: " + reason)
        self.reason = reason
        self.partial = partial


@dataclass(frozen=True)
class Finding:
    type: str
    confidence: int
    confidence_level: str
    line: int
    validator: str
    filename: str
    match_text: Optional[str] = None


@dataclass(frozen=True)
class ScanResult:
    findings: Tuple[Finding, ...] = ()
    suppressed: int = 0
    stats: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RedactResult(ScanResult):
    redacted: str = ""


def scan_text(text, *, checks=None, label=_DEFAULT_LABEL, config=None, suppression_file=None,
              include_match_text=False, timeout=None):
    """Scan a string and return a ScanResult."""
    return _run(["--stdin", "--stdin-name", label], _encode(text), None, checks, config,
                suppression_file, include_match_text, timeout)


def scan_file(path, *, checks=None, recursive=False, enable_preprocessors=False, config=None,
              suppression_file=None, include_match_text=False, timeout=None):
    """Scan a file (or, with recursive=True, a directory) and return a ScanResult."""
    args = ["--file", os.path.abspath(os.fspath(path)),
            "--enable-preprocessors=" + ("true" if enable_preprocessors else "false")]
    if recursive:
        args.append("--recursive")
    return _run(args, None, None, checks, config, suppression_file, include_match_text, timeout)


def redact_text(text, *, strategy="format_preserving", checks=None, label=_DEFAULT_LABEL, config=None,
                suppression_file=None, include_match_text=False, timeout=None):
    """Redact a string with strategy simple, format_preserving or synthetic; return a RedactResult."""
    return _run(["--stdin", "--stdin-name", label], _encode(text), strategy, checks, config,
                suppression_file, include_match_text, timeout)


def _encode(text):
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    data = text.encode("utf-8")
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("text is larger than %d bytes" % MAX_INPUT_BYTES)
    return data


def _run(source_args, stdin, strategy, checks, config, suppression_file, include_match_text, timeout):
    try:
        binary = FerretScanCLI().find_binary(download=False)
    except RuntimeError as e:
        raise FerretScanError(WRAPPER_FAILURE, str(e), str(e))

    env = dict(os.environ)
    env["FERRET_PRECOMMIT"] = "0"  # PRE_COMMIT=1 would otherwise swap in the 6-check precommit profile

    # The binary runs in an empty private directory so nothing in the caller's cwd is discovered.
    with tempfile.TemporaryDirectory(prefix="ferret-scan-") as tmp:
        empty_config = os.path.join(tmp, "empty.yaml")
        with open(empty_config, "w"):
            pass
        findings_file = os.path.join(tmp, "findings.json")
        args = [str(binary), "--format", "json", "--quiet", "--no-color", "--confidence", "all",
                "--fail-on-incomplete", "--config", _abs(config) or empty_config,
                # a path that does not exist loads zero rules
                "--suppression-file", _abs(suppression_file) or os.path.join(tmp, "none.yaml")]
        args += source_args
        if checks:
            args += ["--checks", checks if isinstance(checks, str) else ",".join(_names(checks))]
        if include_match_text:
            args.append("--show-match")
        if strategy is not None:
            args += ["--enable-redaction", "--redaction-strategy", strategy, "--output", findings_file]
        try:
            proc = subprocess.run(args, input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
                                  capture_output=True, cwd=tmp, env=env, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise FerretScanError(None, "", "ferret-scan timed out after %s seconds" % timeout)
        except OSError as e:
            raise FerretScanError(WRAPPER_FAILURE, str(e), "could not start the ferret-scan binary")

        stderr = proc.stderr.decode("utf-8", "replace")
        if proc.returncode not in (0, 3):
            raise FerretScanError(proc.returncode, stderr)

        if strategy is None:
            body, redacted = proc.stdout, None
        else:
            redacted = proc.stdout.decode("utf-8", "replace")
            try:
                with open(findings_file, "rb") as f:
                    body = f.read()
            except OSError:
                body = b""
        try:
            result = _parse(body, redacted)
        except ValueError:
            if proc.returncode == 0:
                raise FerretScanError(0, stderr, "ferret-scan exit 0 without a findings document")
            result = _empty(redacted)
        if proc.returncode == 3:
            raise IncompleteScanError(3, stderr, _reason(stderr), result)
        return result


def _abs(path):
    return os.path.abspath(os.fspath(path)) if path else None


def _names(checks: Iterable[str]):
    return [str(c) for c in checks]


def _empty(redacted):
    return ScanResult() if redacted is None else RedactResult(redacted=redacted)


def _parse(body, redacted):
    """Parse the JSON document; ValueError when it is not one with `stats` and `results`."""
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("not JSON")
    if not isinstance(doc, dict) or not isinstance(doc.get("stats"), dict):
        raise ValueError("no stats")
    # `results` on --file and stdin, `findings` on older builds
    rows = doc.get("results") or doc.get("findings") or []
    findings = tuple(
        Finding(type=r.get("type", ""), confidence=int(r.get("confidence", 0)),
                confidence_level=r.get("confidence_level", ""), line=int(r.get("line_number", 0)),
                validator=r.get("validator", ""), filename=r.get("filename", ""),
                match_text=r.get("text") if "text" in r and r["text"] != "[HIDDEN]" else None)
        for r in rows)
    stats = doc["stats"]
    suppressed = int(stats.get("suppressed", 0))
    if redacted is None:
        return ScanResult(findings, suppressed, stats)
    return RedactResult(findings, suppressed, stats, redacted)


def _reason(stderr):
    lines = [ln.strip() for ln in stderr.splitlines() if ln.strip() and not ln.startswith("WARNING")]
    return "; ".join(lines) or "coverage incomplete"
