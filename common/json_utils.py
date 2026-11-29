import json
from typing import Any, Dict


def as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def is_true_like(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "on"}
    if isinstance(value, (int, float)):
        return value == 1
    return False


def flatten_json(value: Any, prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}

    def walk(v: Any, key: str) -> None:
        if isinstance(v, dict):
            if not v:
                out[key] = "{}"
                return
            for k, item in v.items():
                next_key = f"{key}.{k}" if key else str(k)
                walk(item, next_key)
        elif isinstance(v, list):
            out[key] = json.dumps(v, separators=(",", ":"))
        else:
            out[key] = v

    walk(value, prefix)
    return out
