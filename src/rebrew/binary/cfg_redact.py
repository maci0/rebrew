"""Secret-key redaction helpers shared by ``rebrew cfg show`` and its fast path."""

from itertools import pairwise
from typing import Any

from rebrew.utils import clone_plain

#: Config key suffixes whose values must never be echoed to the terminal /
#: JSON dumps (shell history and CI logs already see argv; do not double-expose).
#: ``dsn`` covers ``[metadata.pgsql] dsn``, whose value embeds the database
#: password in the URL authority.
_SECRET_KEY_SUFFIXES = ("api_key", "password", "secret", "token", "dsn")
_SECRET_KEY_SET = frozenset(_SECRET_KEY_SUFFIXES)
_SECRET_KEY_UNDERSCORE_SUFFIXES = tuple(f"_{suffix}" for suffix in _SECRET_KEY_SUFFIXES)
PLAIN_SCALAR_TYPES = (str, int, float, bool, type(None))


def is_secret_key(key: str) -> bool:
    """True when *key* (dotted or bare) names a credential field."""
    leaf = key.rsplit(".", 1)[-1].lower() if "." in key else key.lower()
    if leaf in _SECRET_KEY_SET or leaf.endswith(_SECRET_KEY_UNDERSCORE_SUFFIXES):
        return True
    # A segment match (`secret_key`, `tokens`, `api_keys`) names a credential
    # too: a trailing plural ``s`` per segment folds back to the singular.
    if "_" not in leaf:
        return leaf.rstrip("s") in _SECRET_KEY_SET
    segments = [segment.rstrip("s") for segment in leaf.split("_")]
    if any(segment in _SECRET_KEY_SET for segment in segments):
        return True
    return any(f"{left}_{right}" in _SECRET_KEY_SET for left, right in pairwise(segments))


def plain_redacted(obj: Any) -> Any:
    """Single-pass plain-Python copy of a tomlkit container with secret keys redacted."""
    if isinstance(obj, dict):
        return {
            k: ("***" if is_secret_key(str(k)) and v not in (None, "") else plain_redacted(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [plain_redacted(v) for v in obj]
    if type(obj) in PLAIN_SCALAR_TYPES:
        return obj
    unwrap = getattr(obj, "unwrap", None)
    return unwrap() if callable(unwrap) else clone_plain(obj)
