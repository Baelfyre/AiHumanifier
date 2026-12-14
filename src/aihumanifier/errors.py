# @codebase_provenance_JEO
"""Public errors used to keep expected input failures explicit."""


class AiHumanifierError(Exception):
    """Base class for expected application errors."""


class InputError(AiHumanifierError):
    """Raised when a supplied path, ref, or report is invalid."""


class ScopeError(AiHumanifierError):
    """Raised when an operation would exceed its configured scope."""


class ToolUnavailable(AiHumanifierError):
    """Raised when an optional, explicitly requested adapter is unavailable."""

