"""Generic helpers for removing empty values from JSON-like data."""

from typing import Any


def is_empty(value: Any) -> bool:
    """Return True for None, blank strings and empty containers.

    ``0`` and ``False`` are real values and are never treated as empty.
    """
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) == 0
    return False


def remove_empty(obj: Any) -> Any:
    """Return a copy of ``obj`` with every empty value (and its key) removed.

    Recursive: a dict or list that becomes empty after cleaning is removed
    from its parent as well.
    """
    if isinstance(obj, dict):
        cleaned = {key: remove_empty(value) for key, value in obj.items()}
        return {key: value for key, value in cleaned.items() if not is_empty(value)}
    if isinstance(obj, list):
        cleaned_items = [remove_empty(item) for item in obj]
        return [item for item in cleaned_items if not is_empty(item)]
    return obj
