"""Metadata validation error.

:class:`MetadataValidationError` is re-exported as
``rebrew.errors.MetadataValidationError``.
"""

from rebrew.errors import RebrewError


class MetadataValidationError(RebrewError, ValueError):
    """Raised when a typed metadata write violates a field rule."""
