# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import sys
from pathlib import Path

# Import ferret_scan from the source tree, not from an installed wheel.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import os
import shutil
import subprocess

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def binary(tmp_path_factory):
    """A ferret-scan binary built from this checkout, or $FERRET_SCAN_BINARY if set.

    Skips when neither is possible (no Go toolchain); CI sets FERRET_SCAN_BINARY.
    """
    override = os.environ.get("FERRET_SCAN_BINARY")
    if override:
        return override
    if not shutil.which("go"):
        pytest.skip("no Go toolchain and FERRET_SCAN_BINARY is not set")
    out = str(tmp_path_factory.mktemp("bin") / ("ferret-scan.exe" if os.name == "nt" else "ferret-scan"))
    subprocess.run(["go", "build", "-trimpath", "-o", out, "./cmd"], cwd=str(REPO_ROOT), check=True, timeout=900)
    return out


@pytest.fixture
def use_binary(binary, monkeypatch):
    monkeypatch.setenv("FERRET_SCAN_BINARY", binary)
    return binary
