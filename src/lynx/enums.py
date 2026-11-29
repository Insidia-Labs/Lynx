"""Lynx's enums: exit codes, and the states, severities and confidence of findings."""

from enum import IntEnum, StrEnum


class ExitCode(IntEnum):
    """Exit codes for the Lynx tool.

    An IntEnum, so `main()` can hand a member straight to `sys.exit`. Scan codes follow
    the Test Suite contract: 0 whenever a scan finished, whatever it found; non-zero
    only when it didn't (a partial scan still finished).
    """

    EXIT_FINISHED = 0
    EXIT_NOT_FINISHED = 2
    EXIT_CHECK_FAILED = 1  # `lynx doctor` found a problem


class FindingState(StrEnum):
    CANDIDATE = "candidate"
    CORROBORATED = "corroborated"
    PROVEN = "proven"
    REFUTED = "refuted"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
