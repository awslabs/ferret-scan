# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Ferret Scan - Sensitive Data Detection Tool

A Python wrapper for the Ferret Scan Go binary: the ``ferret-scan`` command, a
pre-commit hook, and ``scan_text`` / ``scan_file`` / ``redact_text`` that return
parsed results.
"""

from .api import (
    Finding,
    FerretScanError,
    IncompleteScanError,
    RedactResult,
    ScanResult,
    redact_text,
    scan_file,
    scan_text,
)

__all__ = [
    "scan_text",
    "scan_file",
    "redact_text",
    "Finding",
    "ScanResult",
    "RedactResult",
    "FerretScanError",
    "IncompleteScanError",
]

try:
    from importlib.metadata import version
    __version__ = version("ferret-scan")
except ImportError:
    # Fallback for older Python versions or development
    try:
        import pkg_resources
        __version__ = pkg_resources.get_distribution("ferret-scan").version
    except Exception:
        __version__ = "unknown"

__author__ = "AWS"
