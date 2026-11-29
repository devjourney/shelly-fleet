from collections.abc import Sequence
import sys


def format_device_label(ip: str | None, name: str | None = None) -> str:
    ip_clean = (ip or "").strip()
    name_clean = (name or "").strip()
    if ip_clean and name_clean and name_clean != ip_clean:
        return f"{ip_clean} ({name_clean})"
    if ip_clean:
        return ip_clean
    if name_clean:
        return f"(missing ip) ({name_clean})"
    return "(missing ip)"


def vlog(verbose: bool, message: str) -> None:
    if verbose:
        print(f"[verbose] {message}", file=sys.stderr, flush=True)


def print_status(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def print_error(message: str) -> None:
    print(f"Error: {message}", file=sys.stderr, flush=True)


def print_device_errors(errors: Sequence[tuple[str | None, str | None, str]]) -> None:
    if not errors:
        return
    print(f"Encountered errors for {len(errors)} device(s):", file=sys.stderr)
    for ip, name, err in errors:
        label = format_device_label(ip, name)
        print(f"  {label}: {err}", file=sys.stderr)
