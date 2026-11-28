import json
from typing import Any, Dict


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
