# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline tests for scan_text / scan_file / redact_text.

The contract tests stub subprocess.run. The integration tests run a binary
built from this checkout (see conftest.py); nothing here uses the network.
"""

import dataclasses
import re
import subprocess
from pathlib import Path

import pytest

import ferret_scan
from ferret_scan import (
    FerretScanError,
    Finding,
    IncompleteScanError,
    RedactResult,
    ScanResult,
    api,
    redact_text,
    scan_file,
    scan_text,
)

ARN = "arn:aws:iam::000000000001:user/example-user"
EMAIL = "jane.example@example.org"
CARD = "4111 1111 1111 1111"  # the documented Visa test number
CLEAN = "The quarterly planning meeting moved to Tuesday afternoon.\n"
EMPTY_CONFIG_STATS = '{"stats":{"suppressed":0},"results":[]}'


def types(result):
    return [(f.type, f.confidence) for f in result.findings]


# --- surface and packaging -------------------------------------------------------------------


def test_public_surface_is_exactly_the_documented_set():
    assert sorted(ferret_scan.__all__) == sorted(
        ["scan_text", "scan_file", "redact_text", "Finding", "ScanResult", "RedactResult",
         "FerretScanError", "IncompleteScanError"])
    for name in ferret_scan.__all__:
        assert hasattr(ferret_scan, name)
    assert issubclass(IncompleteScanError, FerretScanError)
    assert issubclass(RedactResult, ScanResult)
    assert (Path(ferret_scan.__file__).parent / "py.typed").is_file()


def test_results_are_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        Finding("T", 1, "LOW", 1, "v", "f").type = "X"


def test_no_bytecode_is_tracked():
    root = Path(__file__).resolve().parents[2]
    try:
        out = subprocess.run(["git", "ls-files", "*.pyc"], cwd=str(root), capture_output=True, timeout=60)
    except OSError:
        pytest.skip("no git")
    if out.returncode != 0:
        pytest.skip("not a git checkout")
    assert out.stdout.decode().strip() == ""


def test_readme_names_only_hook_ids_the_repository_defines():
    root = Path(__file__).resolve().parents[2]
    ids = lambda p: set(re.findall(r"^\s*-?\s*-\s*id:\s*(\S+)", p.read_text(encoding="utf-8"), re.M))
    named = ids(root / "python-package" / "README.md")
    assert named and named <= ids(root / ".pre-commit-hooks.yaml")
    assert not (root / "python-package" / ".pre-commit-hooks.yaml").exists()


# --- argv and environment (subprocess.run stubbed) --------------------------------------------


@pytest.fixture
def calls(monkeypatch, tmp_path):
    exe = tmp_path / "ferret-scan"
    exe.write_text("")
    monkeypatch.setenv("FERRET_SCAN_BINARY", str(exe))
    monkeypatch.setenv("PRE_COMMIT", "1")
    seen = []

    def fake_run(args, **kw):
        seen.append((args, kw))
        if "--output" in args:
            Path(args[args.index("--output") + 1]).write_text(EMPTY_CONFIG_STATS)
        return subprocess.CompletedProcess(args, 0, stdout=EMPTY_CONFIG_STATS.encode(), stderr=b"")

    monkeypatch.setattr(api.subprocess, "run", fake_run)
    return seen


def test_scan_text_argv_and_env_contract(calls):
    scan_text(CLEAN)
    args, kw = calls[0]
    assert args[1:3] == ["--format", "json"]
    for flag in ("--stdin", "--quiet", "--no-color", "--fail-on-incomplete"):
        assert flag in args
    assert args[args.index("--confidence") + 1] == "all"
    assert args[args.index("--stdin-name") + 1] == "<stdin>"
    assert not {"--pre-commit-mode", "--show-match", "--enable-redaction", "--checks"} & set(args)
    assert kw["env"]["FERRET_PRECOMMIT"] == "0"
    assert kw["input"] == CLEAN.encode()
    assert kw["cwd"] and kw["capture_output"]
    # pinned config and suppressions live in the private cwd and the suppression file does not exist
    assert args[args.index("--config") + 1].startswith(kw["cwd"])
    assert args[args.index("--suppression-file") + 1].startswith(kw["cwd"])


def test_options_reach_the_argv_and_paths_are_absolute(calls, tmp_path):
    scan_text(CLEAN, checks=["EMAIL", "SSN"], label="req-1", include_match_text=True, timeout=5,
              config="rel.yaml", suppression_file="rel-supp.yaml")
    args, kw = calls[0]
    assert args[args.index("--checks") + 1] == "EMAIL,SSN"
    assert args[args.index("--stdin-name") + 1] == "req-1"
    assert "--show-match" in args and kw["timeout"] == 5
    assert Path(args[args.index("--config") + 1]).is_absolute()
    assert Path(args[args.index("--suppression-file") + 1]).is_absolute()


def test_scan_file_passes_an_absolute_path_and_no_stdin(calls):
    scan_file("some/rel.txt", recursive=True)
    args, kw = calls[0]
    assert Path(args[args.index("--file") + 1]).is_absolute()
    assert "--recursive" in args and "--enable-preprocessors=false" in args and "--stdin" not in args
    assert kw["input"] is None


def test_redact_text_adds_redaction_flags(calls):
    redact_text(CLEAN, strategy="simple")
    args, _ = calls[0]
    assert args[args.index("--redaction-strategy") + 1] == "simple"
    assert "--enable-redaction" in args and "--output" in args


def test_input_checks(calls):
    with pytest.raises(TypeError):
        scan_text(b"bytes")
    monkey_limit = api.MAX_INPUT_BYTES
    api.MAX_INPUT_BYTES = 8
    try:
        with pytest.raises(ValueError):
            scan_text("123456789")
    finally:
        api.MAX_INPUT_BYTES = monkey_limit
    assert calls == []


@pytest.mark.parametrize("rc,stdout,exc", [
    (1, b"", FerretScanError),
    (2, b"", FerretScanError),
    (-9, b"", FerretScanError),
    (0, b'{"results":[]}', FerretScanError),  # exit 0 without stats
    (0, b"not json", FerretScanError),
    (3, b'{"stats":{"suppressed":0},"results":[]}', IncompleteScanError),
    (3, b"", IncompleteScanError),
])
def test_exit_status_mapping(monkeypatch, calls, rc, stdout, exc):
    def fake_run(args, **kw):
        return subprocess.CompletedProcess(args, rc, stdout=stdout, stderr=b"WARNING: x\n  <stdin>: cut short\n")

    monkeypatch.setattr(api.subprocess, "run", fake_run)
    with pytest.raises(exc) as info:
        scan_text(CLEAN)
    assert info.value.returncode == rc
    assert "cut short" in info.value.stderr
    assert "cut short" not in str(info.value) or exc is IncompleteScanError
    if exc is IncompleteScanError:
        assert isinstance(info.value.partial, ScanResult) and info.value.reason == "<stdin>: cut short"


def test_timeout_and_missing_binary_raise(monkeypatch, calls, tmp_path):
    def slow(args, **kw):
        raise subprocess.TimeoutExpired(args, 1)

    monkeypatch.setattr(api.subprocess, "run", slow)
    with pytest.raises(FerretScanError) as info:
        scan_text(CLEAN, timeout=1)
    assert info.value.returncode is None
    monkeypatch.setenv("FERRET_SCAN_BINARY", str(tmp_path / "missing"))
    with pytest.raises(FerretScanError) as info:
        scan_text(CLEAN)
    assert info.value.returncode == 4


def test_exception_text_never_carries_matched_values(monkeypatch, calls):
    def fake_run(args, **kw):
        return subprocess.CompletedProcess(args, 1, stdout=b"", stderr=("bad input " + ARN).encode())

    monkeypatch.setattr(api.subprocess, "run", fake_run)
    with pytest.raises(FerretScanError) as info:
        scan_text("resource: " + ARN)
    assert ARN not in str(info.value) and ARN not in repr(info.value)


# --- against a real binary ---------------------------------------------------------------------


def test_scan_text_baseline(use_binary):
    assert scan_text(CLEAN).findings == ()
    low = scan_text("Contact: " + EMAIL + "\n")
    assert types(low) == [("BUSINESS", 53)]
    assert low.findings[0].confidence_level == "LOW" and low.findings[0].line == 1
    assert low.findings[0].filename == "<stdin>" and low.findings[0].match_text is None
    med = scan_text("resource: " + ARN + "\n")
    assert types(med) == [("AWS_ARN", 75)]
    assert med.stats["total_findings"] == 1 and med.suppressed == 0


def test_match_text_only_on_request(use_binary):
    result = scan_text("resource: " + ARN + "\n", include_match_text=True)
    assert result.findings[0].match_text == ARN
    assert ARN not in repr(scan_text("resource: " + ARN + "\n"))


def test_label_checks_and_file(use_binary, tmp_path):
    assert scan_text("Contact: " + EMAIL, label="req-7").findings[0].filename == "req-7"
    assert scan_text("Contact: " + EMAIL, checks=["CREDIT_CARD"]).findings == ()
    path = tmp_path / "med.txt"
    path.write_text("resource: " + ARN + "\n")
    assert types(scan_file(path)) == [("AWS_ARN", 75)]
    assert types(scan_file(tmp_path, recursive=True)) == [("AWS_ARN", 75)]


@pytest.mark.parametrize("strategy", ["format_preserving", "simple", "synthetic"])
def test_redact_text_masks_every_value(use_binary, strategy):
    text = "resource: %s\ncard: %s\nmail: %s\n" % (ARN, CARD, EMAIL)
    result = redact_text(text, strategy=strategy)
    assert isinstance(result, RedactResult)
    assert {t for t, _ in types(result)} >= {"AWS_ARN", "VISA", "BUSINESS"}
    assert ARN not in result.redacted and EMAIL not in result.redacted
    if strategy != "synthetic":
        assert CARD not in result.redacted
    assert result.redacted.count("\n") == 3
    # a re-scan of the copy does not find the original values
    assert ARN not in " ".join(f.match_text or "" for f in scan_text(result.redacted, include_match_text=True).findings)


def test_results_ignore_pre_commit_env_cwd_config_and_user_suppressions(use_binary, tmp_path, monkeypatch):
    text = "resource: " + ARN + "\n"
    home = tmp_path / "home"
    (home / ".ferret-scan").mkdir(parents=True)
    # a rule file in the user's config dir and a type-disabling config in the cwd
    (home / ".ferret-scan" / "suppressions.yaml").write_text("version: 1\nrules: []\n")
    work = tmp_path / "work"
    work.mkdir()
    (work / ".ferret-scan.yaml").write_text("checks:\n  default: CREDIT_CARD\n")
    (work / ".ferret-scan-suppressions.yaml").write_text("rules: []\n")
    monkeypatch.chdir(work)
    for k, v in (("HOME", str(home)), ("XDG_CONFIG_HOME", str(home)), ("PRE_COMMIT", "1"),
                 ("GIT_HOOK_TYPE", "pre-commit")):
        monkeypatch.setenv(k, v)
    assert types(scan_text(text)) == [("AWS_ARN", 75)]
    assert ARN not in redact_text(text).redacted


def test_oversize_input_raises_incomplete_with_partial_only_on_the_exception(use_binary):
    header = "resource: " + ARN + "\n"
    filler = "the quick brown fox jumps over the lazy dog\n"
    big = header + filler * ((5300000 - len(header)) // len(filler))  # over the 5 MiB cloud-resource cap
    with pytest.raises(IncompleteScanError) as info:
        scan_text(big)
    assert info.value.returncode == 3 and "oversize" in info.value.reason
    assert isinstance(info.value.partial, ScanResult)
    with pytest.raises(IncompleteScanError) as info:
        redact_text(big)
    assert isinstance(info.value.partial, RedactResult)
    under = header + filler * ((5000000 - len(header)) // len(filler))
    assert types(scan_text(under)) == [("AWS_ARN", 75)]


def test_nonzero_exit_carries_stderr(use_binary):
    with pytest.raises(FerretScanError) as info:
        scan_text(CLEAN, config="/nonexistent/ferret.yaml")
    assert info.value.returncode == 1 and info.value.stderr
