"""Fail-closed compiler errors (PLAN.md §12).

The compiler never emits partial output. Any construct outside the supported
subset raises one of these, the CLI exits non-zero, and no file is written.
"""

from __future__ import annotations


class CompileError(Exception):
    """Base class for all DetectForge compile failures."""


class UnsupportedSigmaFeature(CompileError):
    """A Sigma construct outside the supported subset (docs/sigma-support-matrix.md)."""


class UnmappedField(CompileError):
    """A detection field with no mapping in the rule's logsource family."""


class UnknownLogsource(CompileError):
    """A logsource with no anchor in logsource-anchors.yaml."""


class MetadataError(CompileError):
    """Rule metadata missing or failing the DetectForge schema / registry."""
